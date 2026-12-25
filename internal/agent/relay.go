package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"ranium/internal/agent/devices"
	"ranium/internal/proto"
)

// The relay monitors devices that can't run an agent: it polls them, checks in
// for each one, and runs the jobs meant for them. It is idle until the server
// says that connections have been set up for this agent.

const relayRetry = 10 * time.Second

type deviceKey struct{}

// forDevice makes requests to the server on behalf of a device.
func forDevice(ctx context.Context, endpointID string) context.Context {
	return context.WithValue(ctx, deviceKey{}, endpointID)
}

type relay struct {
	a      *Agent
	mu     sync.Mutex
	active bool
	conns  map[string]*relayConn

	pinMu sync.Mutex
}

// startRelay runs the relay unless it is running already. It ends by itself
// when no connections are left.
func (a *Agent) startRelay(ctx context.Context) {
	r := &a.relay
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active {
		return
	}
	r.a, r.active, r.conns = a, true, map[string]*relayConn{}
	go r.run(ctx)
}

func (r *relay) running() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.active }

func (r *relay) run(ctx context.Context) {
	log.Printf("relay: monitoring devices for the server")
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, c := range r.conns {
			c.stop()
		}
		r.active, r.conns = false, nil
	}()
	have := ""
	for ctx.Err() == nil {
		var p proto.RelayPoll
		if err := r.a.doTimeout(ctx, 45*time.Second, "GET", "/api/agent/relay/poll?wait=25&have="+url.QueryEscape(have), nil, &p); err != nil {
			if ctx.Err() == nil {
				log.Printf("relay: %v", err)
			}
			sleep(ctx, relayRetry)
			continue
		}
		if p.Hash != have {
			have = p.Hash
			r.apply(ctx, p.Connections)
			if len(p.Connections) == 0 {
				log.Printf("relay: no devices left to monitor")
				return
			}
		}
		for _, j := range p.Jobs {
			r.mu.Lock()
			c := r.conns[j.ConnectionID]
			r.mu.Unlock()
			go r.a.runJobWith(forDevice(ctx, j.EndpointID), j.Job, func(ctx context.Context, out io.Writer) (json.RawMessage, error) {
				if c == nil {
					return nil, errors.New("the connection to this device was removed")
				}
				return c.exec(ctx, j, out)
			})
		}
	}
}

// apply starts, restarts and stops connections to match the server's list.
func (r *relay) apply(ctx context.Context, list []proto.Connection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := map[string]bool{}
	for _, c := range list {
		keep[c.ID] = true
		old := r.conns[c.ID]
		if old != nil && reflect.DeepEqual(old.cfg, c) {
			continue
		}
		if old != nil {
			old.stop()
		}
		r.conns[c.ID] = r.open(ctx, c)
	}
	for id, c := range r.conns {
		if !keep[id] {
			c.stop()
			delete(r.conns, id)
		}
	}
	r.prunePins(list)
}

// relayConn is one running connection.
type relayConn struct {
	r      *relay
	cfg    proto.Connection
	src    devices.Source
	pin    *devices.Pin
	err    error // why src is nil
	cancel context.CancelFunc
	done   chan struct{}
	wake   chan struct{} // poll now

	jobMu sync.Mutex // one change at a time

	mu        sync.Mutex
	endpoints map[string]string // device key -> endpoint ID
}

func (r *relay) open(ctx context.Context, c proto.Connection) *relayConn {
	ctx, cancel := context.WithCancel(ctx)
	rc := &relayConn{r: r, cfg: c, cancel: cancel, done: make(chan struct{}), wake: make(chan struct{}, 1), endpoints: map[string]string{}}
	secret, err := proto.OpenSecret(c, r.a.cfg.RelayPublic, r.a.cfg.RelayPrivate)
	if err == nil {
		rc.pin = r.pin(c)
		rc.src, err = devices.Open(c, secret, rc.pin)
	}
	rc.err = err
	go rc.run(ctx)
	return rc
}

// stop doesn't wait for a job that is under way: an update of a router goes on
// even if its connection is edited meanwhile.
func (c *relayConn) stop() {
	c.cancel()
	<-c.done
	if c.src != nil {
		c.src.Close()
	}
}

func (c *relayConn) run(ctx context.Context) {
	defer close(c.done)
	last := proto.ConnectionStatus{Devices: -1}
	var reported time.Time
	every := time.Duration(c.r.a.cfg.ScanIntervalMinutes) * time.Minute
	if every <= 0 {
		every = 4 * time.Hour
	}
	scanned := map[string]time.Time{}
	for {
		st := proto.ConnectionStatus{ConnectionID: c.cfg.ID}
		samples, err := []devices.Sample(nil), c.err
		if c.src != nil {
			pctx, cancel := context.WithTimeout(ctx, time.Minute)
			samples, err = c.src.Poll(pctx)
			cancel()
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			st.Error = err.Error()
		}
		st.Devices = len(samples)
		if c.pin != nil {
			st.Certificate = c.pin.String()
		}
		for _, s := range samples {
			if err := c.checkin(ctx, s); err != nil {
				log.Printf("relay: %s: %v", s.Info.Hostname, err)
				continue
			}
			if c.canScan(s) && time.Since(scanned[s.Key]) > every {
				scanned[s.Key] = time.Now()
				go c.scan(ctx, s.Key, io.Discard)
			}
		}
		// Repeat the status now and then, so that the server knows it is current.
		if st != last || time.Since(reported) > time.Minute {
			if st.Error != "" && st.Error != last.Error {
				log.Printf("relay: %s: %s", c.cfg.Address, st.Error)
			}
			if err := c.r.a.do(ctx, "POST", "/api/agent/relay/status", st, nil); err == nil {
				last, reported = st, time.Now()
			}
		}
		c.r.a.mu.Lock()
		d := c.r.a.interval
		c.r.a.mu.Unlock()
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-c.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

func (c *relayConn) canScan(s devices.Sample) bool {
	for _, k := range s.Info.Supports {
		if k == proto.JobScan {
			return true
		}
	}
	return false
}

// endpoint returns the ID of a device's endpoint, creating it if needed.
func (c *relayConn) endpoint(ctx context.Context, key, hostname string) (string, error) {
	c.mu.Lock()
	id := c.endpoints[key]
	c.mu.Unlock()
	if id != "" {
		return id, nil
	}
	var resp proto.DeviceEnrollResponse
	if err := c.r.a.do(ctx, "POST", "/api/agent/relay/enroll", proto.DeviceEnrollRequest{ConnectionID: c.cfg.ID, Key: key, Hostname: hostname}, &resp); err != nil {
		return "", err
	}
	c.mu.Lock()
	c.endpoints[key] = resp.EndpointID
	c.mu.Unlock()
	return resp.EndpointID, nil
}

func (c *relayConn) checkin(ctx context.Context, s devices.Sample) error {
	id, err := c.endpoint(ctx, s.Key, s.Info.Hostname)
	if err != nil {
		return err
	}
	err = c.r.a.do(forDevice(ctx, id), "POST", "/api/agent/checkin", proto.CheckinRequest{Info: s.Info, Metrics: s.Metrics}, nil)
	if errors.Is(err, errNoDevice) {
		c.mu.Lock()
		delete(c.endpoints, s.Key) // it was removed in the console: enroll it again
		c.mu.Unlock()
	}
	return err
}

// scan lists a device's updates and reports them.
func (c *relayConn) scan(ctx context.Context, key string, out io.Writer) error {
	id, err := c.endpoint(ctx, key, "")
	if err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	ups, err := c.src.Scan(sctx, key)
	cancel()
	rep := proto.InventoryReport{Updates: ups, ScannedAt: time.Now().Unix()}
	if ups == nil {
		rep.Updates = []proto.Update{}
	}
	if err != nil {
		rep.Error = err.Error()
	}
	for _, u := range ups {
		fmt.Fprintf(out, "%s %s -> %s\n", u.Name, u.CurrentVersion, u.NewVersion)
	}
	if perr := c.r.a.do(forDevice(ctx, id), "POST", "/api/agent/inventory", rep, nil); perr != nil {
		return perr
	}
	return err
}

func (c *relayConn) exec(ctx context.Context, j proto.DeviceJob, out io.Writer) (json.RawMessage, error) {
	if c.src == nil {
		return nil, c.err
	}
	// The agent must not restart itself or its machine halfway through.
	c.r.a.deviceMu.RLock()
	defer c.r.a.deviceMu.RUnlock()
	c.jobMu.Lock()
	defer c.jobMu.Unlock()
	defer func() {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}()
	switch j.Job.Type {
	case proto.JobScan:
		fmt.Fprintln(out, "Checking for updates...")
		return nil, c.scan(ctx, j.Key, out)
	case proto.JobReboot:
		return nil, c.src.Reboot(ctx, j.Key, out)
	case proto.JobPatch:
		var p proto.PatchParams
		if err := json.Unmarshal(j.Job.Params, &p); err != nil {
			return nil, err
		}
		rebooted, err := c.src.Patch(ctx, j.Key, p, out)
		if serr := c.scan(ctx, j.Key, io.Discard); serr != nil {
			fmt.Fprintf(out, "Checking for updates again failed: %v\n", serr)
		}
		if err != nil {
			return nil, err
		}
		return json.Marshal(proto.PatchResult{Rebooted: rebooted})
	}
	return nil, fmt.Errorf("unsupported job type %q", j.Job.Type)
}

// --- certificates -----------------------------------------------------------

// Accepted certificates are kept next to the config, by connection and by the
// credentials in use: entering them again accepts a new certificate.

func (r *relay) pinFile() string {
	return filepath.Join(filepath.Dir(r.a.cfg.path), "relay-certificates.json")
}

type savedPin struct {
	Secret string `json:"secret"` // the sealed credentials
	Pin    string `json:"pin"`
}

func (r *relay) loadPins() map[string]savedPin {
	pins := map[string]savedPin{}
	if b, err := os.ReadFile(r.pinFile()); err == nil {
		_ = json.Unmarshal(b, &pins)
	}
	return pins
}

func (r *relay) savePins(pins map[string]savedPin) {
	b, _ := json.MarshalIndent(pins, "", "  ")
	tmp := r.pinFile() + ".tmp"
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, r.pinFile())
	}
	if err != nil {
		log.Printf("relay: remember certificates: %v", err)
	}
}

func (r *relay) pin(c proto.Connection) *devices.Pin {
	r.pinMu.Lock()
	defer r.pinMu.Unlock()
	value := ""
	if p := r.loadPins()[c.ID]; p.Secret == c.Secret {
		value = p.Pin
	}
	return devices.NewPin(value, func(v string) {
		r.pinMu.Lock()
		defer r.pinMu.Unlock()
		pins := r.loadPins()
		pins[c.ID] = savedPin{c.Secret, v}
		r.savePins(pins)
	})
}

func (r *relay) prunePins(list []proto.Connection) {
	r.pinMu.Lock()
	defer r.pinMu.Unlock()
	pins, keep := r.loadPins(), map[string]savedPin{}
	for _, c := range list {
		if p, ok := pins[c.ID]; ok {
			keep[c.ID] = p
		}
	}
	if len(keep) != len(pins) {
		r.savePins(keep)
	}
}
