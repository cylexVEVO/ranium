// Package devices polls network devices that can't run an agent.
package devices

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"ranium/internal/proto"
)

// Sample is the state of one device.
type Sample struct {
	// Key tells the devices of a source apart. It is empty if there is only one.
	Key     string
	Info    proto.SystemInfo
	Metrics proto.Metrics
}

// Source polls what a connection leads to. Its methods may be called at the
// same time.
type Source interface {
	// Poll returns the devices that are reachable right now.
	Poll(ctx context.Context) ([]Sample, error)
	// Scan lists the available updates of a device.
	Scan(ctx context.Context, key string) ([]proto.Update, error)
	// Patch installs updates and returns once the device is back.
	Patch(ctx context.Context, key string, p proto.PatchParams, out io.Writer) (rebooted bool, err error)
	Reboot(ctx context.Context, key string, out io.Writer) error
	Close()
}

// ErrUnsupported is returned for jobs a type of device can't do.
var ErrUnsupported = errors.New("not supported for this type of device")

// ErrReadOnly is returned for jobs that change a device whose connection
// doesn't allow that.
var ErrReadOnly = errors.New("this connection is read-only: turn on updates and restarts for it under Settings → Network devices")

// Open prepares a source. It doesn't connect yet.
func Open(c proto.Connection, s proto.ConnectionSecret, pin *Pin) (Source, error) {
	switch c.Type {
	case proto.ConnRouterOS:
		return newRouterOS(c, s, pin), nil
	case proto.ConnUniFi:
		return newUniFi(c, s, pin), nil
	case proto.ConnSNMP:
		return newSNMP(c, s)
	}
	return nil, fmt.Errorf("this agent doesn't support connections of type %q: update the agent", c.Type)
}

// hostPort splits an address, which may lack the port.
func hostPort(addr string, port int) (string, int) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.Trim(addr, "[]"), port
	}
	if n, err := strconv.Atoi(p); err == nil {
		port = n
	}
	return h, port
}

// counters turns the byte counters of interfaces into rates.
type counters struct {
	at   time.Time
	prev map[string][2]uint64
}

// rates fills in the rates of the interfaces since the previous call. bytes has
// the received and sent bytes of each. wrap is the size of the counters if they
// are small enough to overflow between two calls, and 0 otherwise.
func (c *counters) rates(at time.Time, ifs []proto.InterfaceStats, bytes map[string][2]uint64, wrap uint64) {
	dt := at.Sub(c.at).Seconds()
	rate := func(old, cur uint64) float64 {
		if cur < old {
			if wrap == 0 || old-cur < wrap/2 {
				return 0 // the counter was reset
			}
			cur += wrap
		}
		return round1(float64(cur-old) / dt)
	}
	if c.prev != nil && dt > 0 {
		for i := range ifs {
			cur, ok1 := bytes[ifs[i].Name]
			old, ok2 := c.prev[ifs[i].Name]
			if ok1 && ok2 {
				ifs[i].RxBps, ifs[i].TxBps = rate(old[0], cur[0]), rate(old[1], cur[1])
			}
		}
	}
	c.at, c.prev = at, bytes
}

// setTraffic marks the interface that stands for the device's traffic: the
// chosen one, else the one with the default route, else none. It reports
// whether the chosen one exists.
func setTraffic(m *proto.Metrics, chosen, route string) bool {
	name := route
	if chosen != "" {
		name = chosen
	}
	for i := range m.Interfaces {
		if f := &m.Interfaces[i]; f.Name == name && name != "" {
			f.Traffic = true
			m.NetRxBps, m.NetTxBps = f.RxBps, f.TxBps
			return true
		}
	}
	m.Lacks = append(m.Lacks, proto.LacksNet)
	return chosen == ""
}

func limitInterfaces(ifs []proto.InterfaceStats) []proto.InterfaceStats {
	return ifs[:min(len(ifs), proto.MaxInterfaces)]
}

func percent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return round1(float64(used) / float64(total) * 100)
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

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
