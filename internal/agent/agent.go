// Package agent implements the Ranium endpoint agent.
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"ranium/internal/agent/pkgmgr"
	"ranium/internal/proto"
)

var errUnauthorized = errors.New("unauthorized")

// errNoDevice means that the server doesn't know the device a request is about.
var errNoDevice = errors.New("the server has no such device")

type Agent struct {
	cfg   *Config
	http  *http.Client
	pm    pkgmgr.Manager
	col   *collector
	pkgMu sync.Mutex // one package-manager operation at a time

	mu       sync.Mutex // also guards cfg.Token
	interval time.Duration

	patches sync.WaitGroup // patch jobs whose result isn't reported yet

	// Service is true when running under a service manager. On Windows the
	// agent relies on it to restart after a self-update.
	Service bool

	liveMu sync.Mutex
	live   bool // a process stream is running

	software softwareState
	hardenMu sync.Mutex // one run of the configuration checks at a time

	relay    relay
	deviceMu sync.RWMutex // read-locked by jobs on devices, which a restart would cut off
}

func New(cfg *Config) *Agent {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.InsecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	pm := pkgmgr.Detect()
	if cfg.RelayPrivate == "" {
		if err := cfg.newRelayKey(); err != nil {
			log.Printf("relay key: %v", err)
		}
	}
	return &Agent{
		cfg:      cfg,
		http:     &http.Client{Transport: tr, Timeout: 60 * time.Second},
		pm:       pm,
		col:      &collector{pkgName: pm.Name(), relayKey: cfg.RelayPublic},
		interval: 30 * time.Second,
	}
}

// Run blocks until ctx is cancelled and running installations are over.
func (a *Agent) Run(ctx context.Context) error {
	log.Printf("ranium-agent %s starting (package manager: %s, server: %s)", Version, a.pm.Name(), a.cfg.ServerURL)
	cleanupOldBinary()
	defer a.patches.Wait()
	for ctx.Err() == nil {
		if a.token() == "" {
			if err := a.enroll(ctx); err != nil {
				log.Printf("enroll failed: %v (retrying in 30s)", err)
				sleep(ctx, 30*time.Second)
				continue
			}
		}
		err := a.session(ctx)
		if errors.Is(err, errUnauthorized) {
			log.Printf("server rejected agent token; re-enrolling")
			a.setCredentials("", "")
			continue
		}
	}
	return nil
}

// session runs the check-in, polling and scanning loops until one fails with errUnauthorized.
func (a *Agent) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	polled := make(chan struct{})
	defer func() {
		cancel()
		<-polled // no more jobs start, so Run can wait for the ones there are
	}()
	errc := make(chan error, 5)
	go func() { errc <- a.checkinLoop(ctx) }()
	go func() { defer close(polled); errc <- a.pollLoop(ctx) }()
	go func() { errc <- a.scanLoop(ctx) }()
	go func() { errc <- a.softwareLoop(ctx) }()
	go func() { errc <- a.hardeningLoop(ctx) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Agent) token() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Token
}

func (a *Agent) setCredentials(id, token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.EndpointID, a.cfg.Token = id, token
}

func (a *Agent) enroll(ctx context.Context) error {
	if a.cfg.EnrollToken == "" {
		return fmt.Errorf("no enrollment token configured")
	}
	hn, _ := os.Hostname()
	var resp proto.EnrollResponse
	err := a.do(ctx, "POST", "/api/agent/enroll", proto.EnrollRequest{
		EnrollToken: a.cfg.EnrollToken, MachineID: a.cfg.MachineID, Hostname: hn,
	}, &resp)
	if err != nil {
		return err
	}
	a.setCredentials(resp.EndpointID, resp.Token)
	if err := a.cfg.Save(); err != nil {
		log.Printf("warning: could not persist config: %v", err)
	}
	log.Printf("enrolled as endpoint %s", resp.EndpointID)
	return nil
}

func (a *Agent) checkinLoop(ctx context.Context) error {
	for {
		var resp proto.CheckinResponse
		err := a.do(ctx, "POST", "/api/agent/checkin", proto.CheckinRequest{
			Info: a.col.info(ctx), Metrics: a.col.metrics(ctx), Software: a.software.status(),
		}, &resp)
		if errors.Is(err, errUnauthorized) {
			return err
		}
		if err != nil {
			log.Printf("checkin: %v", err)
		} else if resp.CheckinInterval > 0 {
			a.mu.Lock()
			a.interval = time.Duration(resp.CheckinInterval) * time.Second
			a.mu.Unlock()
		}
		if err == nil && resp.WantSoftware {
			a.sendSoftware(ctx)
		}
		a.mu.Lock()
		d := a.interval
		a.mu.Unlock()
		if !sleep(ctx, d) {
			return ctx.Err()
		}
	}
}

// pollLoop long-polls the server for jobs so that actions start within a second.
func (a *Agent) pollLoop(ctx context.Context) error {
	for ctx.Err() == nil {
		var resp proto.PollResponse
		path := "/api/agent/poll?wait=25&relay=0"
		if a.relay.running() {
			path = "/api/agent/poll?wait=25&relay=1"
		}
		err := a.doTimeout(ctx, 45*time.Second, "GET", path, nil, &resp)
		if errors.Is(err, errUnauthorized) {
			return err
		}
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("poll: %v", err)
			}
			sleep(ctx, 10*time.Second)
			continue
		}
		for _, j := range resp.Jobs {
			if j.Type == proto.JobPatch {
				a.patches.Add(1)
			}
			go a.runJob(ctx, j)
		}
		if resp.LiveProcesses {
			a.startLive(ctx)
		}
		if resp.Relay {
			a.startRelay(ctx)
		}
	}
	return ctx.Err()
}

func (a *Agent) scanLoop(ctx context.Context) error {
	every := time.Duration(a.cfg.ScanIntervalMinutes) * time.Minute
	if every <= 0 {
		every = 4 * time.Hour
	}
	t := time.NewTimer(5 * time.Second) // initial scan shortly after start
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		if err := a.scanAndReport(ctx, io.Discard); errors.Is(err, errUnauthorized) {
			return err
		}
		t.Reset(every)
	}
}

func (a *Agent) scanAndReport(ctx context.Context, w io.Writer) error {
	a.pkgMu.Lock()
	ups, err := a.pm.Scan(ctx, w)
	a.pkgMu.Unlock()
	rep := proto.InventoryReport{Updates: ups, ScannedAt: time.Now().Unix(), RebootRequired: a.pm.RebootRequired(ctx)}
	if ups == nil {
		rep.Updates = []proto.Update{}
	}
	if err != nil {
		rep.Error = err.Error()
		log.Printf("scan: %v", err)
	}
	if perr := a.do(ctx, "POST", "/api/agent/inventory", rep, nil); perr != nil {
		return perr
	}
	return err
}

// --- jobs -------------------------------------------------------------------

// jobLog collects job output and periodically ships it to the server.
type jobLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

const maxOutput = 256 << 10

func (l *jobLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buf.Len() < maxOutput {
		l.buf.Write(p)
		if l.buf.Len() >= maxOutput {
			l.buf.WriteString("\n... output truncated ...\n")
		}
	}
	return len(p), nil
}

func (l *jobLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.buf.String() }

func (a *Agent) runJob(ctx context.Context, j proto.Job) {
	var after func()
	a.runJobWith(ctx, j, func(ctx context.Context, out io.Writer) (result json.RawMessage, err error) {
		result, after, err = a.execJob(ctx, j, out)
		return result, err
	})
	if j.Type == proto.JobPatch {
		a.patches.Done()
	}
	if after != nil {
		after()
	}
}

// runJobWith runs a job with exec and reports its output and result.
func (a *Agent) runJobWith(ctx context.Context, j proto.Job, exec func(context.Context, io.Writer) (json.RawMessage, error)) {
	out := &jobLog{}
	done := make(chan struct{})
	go func() { // stream progress every 3s
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		last := 0
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if s := out.String(); len(s) != last {
					last = len(s)
					_ = a.do(ctx, "POST", fmt.Sprintf("/api/agent/jobs/%d/progress", j.ID), proto.JobProgress{Output: s}, nil)
				}
			}
		}
	}()

	result, err := exec(ctx, out)
	close(done)

	res := proto.JobResult{Status: proto.StatusSucceeded, Result: result}
	if err != nil {
		fmt.Fprintf(out, "\nERROR: %v\n", err)
		res.Status = proto.StatusFailed
	}
	res.Output = out.String()
	rctx := ctx
	if ctx.Err() != nil {
		// The agent is stopping, or was removed from the server. Still try to
		// say how it went, without holding things up for long.
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
	}
	// Results matter; retry a few times if the server is briefly unreachable.
	for i := 0; i < 5; i++ {
		if err := a.do(rctx, "POST", fmt.Sprintf("/api/agent/jobs/%d/result", j.ID), res, nil); err == nil || errors.Is(err, errUnauthorized) {
			break
		}
		if !sleep(rctx, time.Duration(i+1)*5*time.Second) {
			break
		}
	}
}

// execJob runs a job. after, if set, runs once the result has been reported
// (a reboot, or a restart into a new agent binary).
func (a *Agent) execJob(ctx context.Context, j proto.Job, out io.Writer) (result json.RawMessage, after func(), err error) {
	switch j.Type {
	case proto.JobScan:
		fmt.Fprintf(out, "Scanning for updates with %s...\n", a.pm.Name())
		err := a.scanAndReport(ctx, out)
		return nil, nil, err

	case proto.JobPatch:
		var p proto.PatchParams
		if err := json.Unmarshal(j.Params, &p); err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(out, "Installing updates (mode=%s, reboot=%s) with %s\n", p.Mode, p.Reboot, a.pm.Name())
		a.pkgMu.Lock()
		if ctx.Err() != nil {
			a.pkgMu.Unlock()
			return nil, nil, fmt.Errorf("the agent stopped before the installation started")
		}
		// Not cancelled with ctx: killing a package manager halfway can leave
		// packages broken. Run waits for it instead.
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Hour)
		err := pkgmgr.InstallPatch(pctx, a.pm, p, out)
		a.pkgMu.Unlock()
		cancel()
		fmt.Fprintln(out, "\nRescanning...")
		_ = a.scanAndReport(ctx, io.Discard)
		a.collectSoftware(ctx)
		if err != nil {
			return nil, nil, err
		}
		need := a.pm.RebootRequired(context.WithoutCancel(ctx))
		wanted := p.Reboot == proto.RebootAlways || (p.Reboot == proto.RebootIfRequired && need)
		reboot := wanted && ctx.Err() == nil
		switch {
		case wanted && !reboot:
			fmt.Fprintln(out, "Not rebooting: the agent is stopping or was removed from the server.")
		case reboot:
			fmt.Fprintln(out, "Rebooting in 10 seconds.")
		case need:
			fmt.Fprintln(out, "A reboot is required to finish applying updates.")
		}
		res, _ := json.Marshal(proto.PatchResult{Reboot: reboot})
		if reboot {
			return res, a.rebootNow, nil
		}
		return res, nil, nil

	case proto.JobHardening:
		return nil, nil, a.checkHardening(ctx, out)

	case proto.JobReboot:
		// The server holds reboots back while it knows of a patch job. This
		// also covers one it has given up on.
		if !a.pkgMu.TryLock() {
			fmt.Fprintln(out, "Waiting for a package operation to finish.")
			a.pkgMu.Lock()
		}
		a.pkgMu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		fmt.Fprintln(out, "Rebooting in 10 seconds.")
		return nil, a.rebootNow, nil

	case proto.JobUpdateAgent:
		var p proto.UpdateAgentParams
		if err := json.Unmarshal(j.Params, &p); err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(out, "Updating agent %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		a.pkgMu.Lock() // don't swap binaries in the middle of a patch job
		err := a.selfUpdate(ctx, p, out)
		a.pkgMu.Unlock()
		if errors.Is(err, errAlreadyCurrent) {
			return nil, nil, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if runtime.GOOS == "windows" && !a.Service {
			fmt.Fprintln(out, "The agent is not running as a service: restart it to use the new version.")
			return nil, nil, nil
		}
		fmt.Fprintln(out, "Restarting the agent.")
		return nil, func() {
			a.deviceMu.Lock() // released by the restart
			a.restartSelf()
			a.deviceMu.Unlock()
		}, nil

	case proto.JobSensor:
		var p proto.SensorParams
		if err := json.Unmarshal(j.Params, &p); err != nil {
			return nil, nil, err
		}
		rows, err := a.runSensor(ctx, p)
		if err != nil {
			return nil, nil, err
		}
		b, _ := json.Marshal(proto.SensorResult{Rows: rows})
		return b, nil, nil
	}
	return nil, nil, fmt.Errorf("unsupported job type %q", j.Type)
}

// rebootNow restarts the machine once no package operation or device job is
// running, and keeps new ones from starting while it goes down.
func (a *Agent) rebootNow() {
	time.Sleep(10 * time.Second)
	a.deviceMu.Lock() // before pkgMu, as when the agent restarts itself
	defer a.deviceMu.Unlock()
	a.pkgMu.Lock()
	defer a.pkgMu.Unlock()
	defer time.Sleep(5 * time.Minute) // normally the machine is gone by then
	log.Printf("rebooting as requested by server")
	if runtime.GOOS == "windows" {
		_ = exec.Command("shutdown.exe", "/r", "/t", "0", "/c", "Ranium: reboot requested by administrator").Run()
		return
	}
	if err := exec.Command("systemctl", "reboot").Run(); err != nil {
		if err := exec.Command("reboot").Run(); err != nil {
			log.Printf("reboot failed: %v", err)
		}
	}
}

// --- HTTP -------------------------------------------------------------------

func (a *Agent) do(ctx context.Context, method, path string, body, out any) error {
	return a.doTimeout(ctx, 0, method, path, body, out)
}

func (a *Agent) doTimeout(ctx context.Context, timeout time.Duration, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.ServerURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ranium-agent/"+Version)
	token := a.token()
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	device, _ := ctx.Value(deviceKey{}).(string)
	if device != "" {
		req.Header.Set(proto.DeviceHeader, device)
	}
	client := a.http
	if timeout > 0 {
		c := *a.http
		c.Timeout = 0
		client = &c
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized && token != "" {
		return errUnauthorized
	}
	if resp.StatusCode == http.StatusGone && device != "" {
		return errNoDevice
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ScanOnce is used by the `scan` CLI subcommand for troubleshooting.
func ScanOnce(ctx context.Context, w io.Writer) ([]proto.Update, string, error) {
	pm := pkgmgr.Detect()
	ups, err := pm.Scan(ctx, w)
	return ups, pm.Name(), err
}
