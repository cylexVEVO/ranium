package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"ranium/internal/agent/pkgmgr"
	"ranium/internal/proto"
)

var serviceNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]*$`)

// runSensor answers a question. Each returned row is one value; the server
// groups identical rows across endpoints.
func (a *Agent) runSensor(ctx context.Context, p proto.SensorParams) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	switch p.Sensor {
	case "os":
		si := a.col.info(ctx)
		return []string{strings.TrimSpace(si.Platform + " " + si.PlatformVersion)}, nil
	case "kernel":
		return []string{a.col.info(ctx).KernelVersion}, nil
	case "agent_version":
		return []string{Version}, nil
	case "uptime_days":
		up, err := host.UptimeWithContext(ctx)
		if err != nil {
			return nil, err
		}
		return []string{strconv.FormatUint(up/86400, 10)}, nil
	case "reboot_required":
		return []string{strconv.FormatBool(a.pm.RebootRequired(ctx))}, nil
	case "pending_updates":
		a.pkgMu.Lock()
		ups, err := a.pm.Scan(ctx, io.Discard)
		a.pkgMu.Unlock()
		if err != nil {
			return nil, err
		}
		return []string{strconv.Itoa(len(ups))}, nil
	case "package_version", "package_search":
		if strings.TrimSpace(p.Arg) == "" {
			return nil, fmt.Errorf("a package name is required")
		}
		rows, err := a.pm.Installed(ctx, strings.TrimSpace(p.Arg), p.Sensor == "package_version")
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return []string{"[not installed]"}, nil
		}
		if p.Sensor == "package_version" {
			for i, r := range rows {
				if _, v, ok := strings.Cut(r, " "); ok {
					rows[i] = v
				}
			}
		}
		return rows, nil
	case "service_status":
		return serviceStatus(ctx, strings.TrimSpace(p.Arg))
	case "listening_ports":
		return listeningPorts(ctx)
	case "top_processes":
		return topProcesses(ctx)
	case "logged_in_users":
		us, err := host.UsersWithContext(ctx)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		var rows []string
		for _, u := range us {
			if !seen[u.User] {
				seen[u.User] = true
				rows = append(rows, u.User)
			}
		}
		if len(rows) == 0 {
			rows = []string{"[no users]"}
		}
		return rows, nil
	case "file_exists":
		if p.Arg == "" {
			return nil, fmt.Errorf("a path is required")
		}
		_, err := os.Stat(p.Arg)
		return []string{strconv.FormatBool(err == nil)}, nil
	case "file_sha256":
		f, err := os.Open(p.Arg)
		if err != nil {
			return []string{"[not found]"}, nil
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil, err
		}
		return []string{hex.EncodeToString(h.Sum(nil))}, nil
	}
	return nil, fmt.Errorf("unknown sensor %q", p.Sensor)
}

func serviceStatus(ctx context.Context, name string) ([]string, error) {
	if !serviceNameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid service name")
	}
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "windows":
		var st string
		err := pkgmgr.PowerShell(ctx, nil, fmt.Sprintf(
			`$s = Get-Service -Name '%s' -ErrorAction SilentlyContinue; $v = if ($s) { [string]$s.Status } else { 'not-found' }; Write-Output ('##RANIUM-JSON##' + (ConvertTo-Json $v))`, name), &st)
		if err != nil {
			return nil, err
		}
		return []string{strings.ToLower(st)}, nil
	case hasBin("systemctl") && isDir("/run/systemd/system"):
		cmd = exec.CommandContext(ctx, "systemctl", "is-active", name)
	case hasBin("rc-service"):
		cmd = exec.CommandContext(ctx, "rc-service", name, "status")
	default:
		return []string{"[no service manager]"}, nil
	}
	out, _ := cmd.CombinedOutput()
	s := strings.ToLower(strings.TrimSpace(string(out)))
	if cmd.Args[0] == "rc-service" {
		switch {
		case strings.Contains(s, "does not exist"):
			s = "not-found"
		case strings.Contains(s, "started"):
			s = "active"
		case strings.Contains(s, "stopped"):
			s = "inactive"
		case strings.Contains(s, "crashed"):
			s = "failed"
		}
	}
	if s == "" {
		s = "unknown"
	}
	return []string{s}, nil
}

func listeningPorts(ctx context.Context) ([]string, error) {
	conns, err := net.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	names := map[int32]string{}
	var rows []string
	for _, c := range conns {
		proto := "tcp"
		if c.Type == 2 { // SOCK_DGRAM
			proto = "udp"
		}
		if proto == "tcp" && c.Status != "LISTEN" {
			continue
		}
		if proto == "udp" && c.Raddr.Port != 0 {
			continue
		}
		name, ok := names[c.Pid]
		if !ok && c.Pid > 0 {
			if p, err := process.NewProcessWithContext(ctx, c.Pid); err == nil {
				name, _ = p.NameWithContext(ctx)
			}
			names[c.Pid] = name
		}
		if name == "" {
			name = "?"
		}
		row := fmt.Sprintf("%s/%d (%s)", proto, c.Laddr.Port, name)
		if !seen[row] {
			seen[row] = true
			rows = append(rows, row)
		}
	}
	sort.Strings(rows)
	if len(rows) == 0 {
		rows = []string{"[none]"}
	}
	return rows, nil
}

func topProcesses(ctx context.Context) ([]string, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	type pc struct {
		name string
		cpu  float64
	}
	var list []pc
	for _, p := range procs {
		c, err := p.CPUPercentWithContext(ctx)
		if err != nil {
			continue
		}
		n, _ := p.NameWithContext(ctx)
		list = append(list, pc{n, c})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].cpu > list[j].cpu })
	var rows []string
	for i := 0; i < len(list) && i < 5; i++ {
		rows = append(rows, list[i].name)
	}
	return rows, nil
}

func hasBin(b string) bool { _, err := exec.LookPath(b); return err == nil }

func isDir(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }
