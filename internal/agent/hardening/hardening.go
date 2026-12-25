// Package hardening checks an endpoint for settings that weaken its security.
// The checks are described in proto.Checks. They only read: nothing is
// changed, and no secret is ever part of a result.
package hardening

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strings"

	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"ranium/internal/proto"
)

type Options struct {
	ServerURL   string // the Ranium server this agent talks to
	InsecureTLS bool
}

// A check returns what is wrong, or nothing if all is well. An error means the
// question couldn't be answered, which must never look like a pass.
type check func(ctx context.Context) ([]string, error)

// notApplicable is returned by checks that make no sense on an endpoint.
type notApplicable string

func (e notApplicable) Error() string { return string(e) }

// Run performs every check for this operating system, in catalogue order.
func Run(ctx context.Context, opt Options) []proto.CheckResult {
	checks := platformChecks(ctx)
	checks["agent-transport"] = func(context.Context) ([]string, error) { return agentTransport(opt) }
	checks["exposed-services"] = func(ctx context.Context) ([]string, error) { return listening(ctx, exposed) }
	checks["cleartext-services"] = func(ctx context.Context) ([]string, error) { return listening(ctx, cleartext) }
	var out []proto.CheckResult
	for _, def := range proto.Checks {
		if def.OS == "" || def.OS == runtime.GOOS {
			out = append(out, runCheck(ctx, def.ID, checks[def.ID]))
		}
	}
	return out
}

func runCheck(ctx context.Context, id string, fn check) (r proto.CheckResult) {
	r = proto.CheckResult{ID: id, Status: proto.CheckUnknown}
	defer func() { // a bug in one check mustn't take the agent down
		if p := recover(); p != nil {
			r = proto.CheckResult{ID: id, Status: proto.CheckUnknown, Detail: proto.CleanField(fmt.Sprintf("internal error: %v", p))}
		}
	}()
	if fn == nil {
		r.Detail = "this agent doesn't have the check"
		return r
	}
	found, err := fn(ctx)
	var na notApplicable
	switch {
	case len(found) > 0: // also if something else couldn't be read
		r.Status = proto.CheckFail
		if err != nil {
			r.Detail = proto.CleanField("Not everything could be checked: " + err.Error())
		}
	case errors.As(err, &na):
		r.Status, r.Detail = proto.CheckNA, proto.CleanField(string(na))
	case err != nil:
		r.Detail = proto.CleanField(err.Error())
	default:
		r.Status = proto.CheckPass
	}
	for i := range found {
		found[i] = proto.CleanField(found[i])
	}
	slices.Sort(found)
	r.Evidence = slices.Compact(found)
	if n := len(r.Evidence); n > proto.MaxCheckEvidence {
		r.Evidence, r.More = r.Evidence[:proto.MaxCheckEvidence], n-proto.MaxCheckEvidence
	}
	return r
}

func agentTransport(opt Options) ([]string, error) {
	u, err := url.Parse(opt.ServerURL)
	if err != nil {
		return nil, errors.New("the server address isn't a valid URL")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); host == "localhost" || (err == nil && ip.IsLoopback()) {
		return nil, nil // never leaves the machine
	}
	if u.Scheme != "https" {
		return []string{"The agent uses unencrypted HTTP"}, nil
	}
	if opt.InsecureTLS {
		return []string{"The agent accepts any certificate (--insecure)"}, nil
	}
	return nil, nil
}

// --- listening services -----------------------------------------------------

type port struct {
	proto string
	num   uint32
}

// Ports of services that are commonly run without authentication.
var exposed = map[port]string{
	{"tcp", 6379}:  "Redis",
	{"tcp", 11211}: "Memcached",
	{"udp", 11211}: "Memcached",
	{"tcp", 27017}: "MongoDB",
	{"tcp", 9200}:  "Elasticsearch",
	{"tcp", 2379}:  "etcd",
	{"tcp", 2375}:  "Docker API",
	{"tcp", 10255}: "Kubelet read-only API",
	{"tcp", 6000}:  "X11",
}

// Ports of services that don't encrypt. 514/tcp (rsh) is left out, since
// syslog servers use it too.
var cleartext = map[port]string{
	{"tcp", 21}:  "FTP",
	{"tcp", 23}:  "Telnet",
	{"tcp", 512}: "rexec",
	{"tcp", 513}: "rlogin",
	{"udp", 69}:  "TFTP",
}

type listener struct {
	port
	ip      string
	process string
}

func listening(ctx context.Context, services map[port]string) ([]string, error) {
	conns, err := net.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		return nil, fmt.Errorf("can't list listening ports: %w", err)
	}
	var ls []listener
	for _, c := range conns {
		l := listener{port: port{"tcp", c.Laddr.Port}, ip: c.Laddr.IP}
		if c.Type == 2 { // SOCK_DGRAM
			l.proto = "udp"
		}
		if (l.proto == "tcp" && c.Status != "LISTEN") || (l.proto == "udp" && c.Raddr.Port != 0) || services[l.port] == "" {
			continue
		}
		if c.Pid > 0 {
			if p, err := process.NewProcessWithContext(ctx, c.Pid); err == nil {
				l.process, _ = p.NameWithContext(ctx)
			}
		}
		ls = append(ls, l)
	}
	return reachable(ls, services), nil
}

// reachable describes the services that listen on more than the loopback
// interface.
func reachable(ls []listener, services map[port]string) []string {
	var out []string
	for _, l := range ls {
		name := services[l.port]
		if name == "" {
			continue
		}
		where := "all addresses"
		if ip, err := netip.ParseAddr(l.ip); err == nil && !ip.IsUnspecified() {
			if ip.Unmap().IsLoopback() {
				continue
			}
			where = ip.Unmap().WithZone("").String()
		}
		s := fmt.Sprintf("%s port %d/%s on %s", name, l.num, l.proto, where)
		if l.process != "" {
			s += " (" + strings.TrimSuffix(l.process, ".exe") + ")"
		}
		out = append(out, s)
	}
	return out
}
