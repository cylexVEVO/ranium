package devices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ranium/internal/agent/pkgmgr"
	"ranium/internal/proto"
	"ranium/internal/vercmp"
)

// The IDs of the updates of a RouterOS device.
const (
	updRouterOS   = "routeros"
	updRouterBOOT = "routerboot"
)

const (
	routerSlowEvery  = 5 * time.Minute  // for what rarely changes
	routerRebootWait = 15 * time.Minute // download, install and boot
)

// routerOS polls a MikroTik device through the REST API of RouterOS 7.
type routerOS struct {
	api      *apiClient
	opt      proto.ConnectionOptions
	interval time.Duration // between looks at a device that is restarting

	mu     sync.Mutex // guards the rest, and is held while polling
	rates  counters
	slow   routerSlow
	slowAt time.Time
}

type routerSlow struct {
	name, model, serial, wan string
	ips                      []string
}

func newRouterOS(c proto.Connection, s proto.ConnectionSecret, pin *Pin) *routerOS {
	r := &routerOS{opt: c.Options, interval: 5 * time.Second}
	r.api = newAPIClient(c.Address, 443, pin, func(req *http.Request) { req.SetBasicAuth(s.Username, s.Password) })
	r.api.reason = func(status int, body []byte) string {
		var e struct{ Message, Detail string }
		_ = json.Unmarshal(body, &e)
		switch {
		case status == http.StatusUnauthorized:
			return "the router refused the login: check the username and password, and that the user's group has the policies read, api and rest-api"
		case strings.Contains(e.Detail, "not enough permissions"):
			return "the user isn't allowed to do this"
		case e.Detail != "":
			return e.Detail
		case e.Message != "":
			return e.Message
		}
		return fmt.Sprintf("the router answered with status %d", status)
	}
	return r
}

func (r *routerOS) Close() { r.api.http.CloseIdleConnections() }

func (r *routerOS) get(ctx context.Context, path string, out any) error {
	return r.api.do(ctx, "GET", "/rest/"+path, nil, out)
}

func (r *routerOS) post(ctx context.Context, path string, out any) error {
	return r.api.do(ctx, "POST", "/rest/"+path, struct{}{}, out)
}

// routerResource is /system/resource. RouterOS sends every value as a string.
type routerResource struct {
	Arch      string `json:"architecture-name"`
	Board     string `json:"board-name"`
	CPU       string `json:"cpu"`
	CPUCount  string `json:"cpu-count"`
	CPULoad   string `json:"cpu-load"`
	FreeDisk  string `json:"free-hdd-space"`
	TotalDisk string `json:"total-hdd-space"`
	FreeMem   string `json:"free-memory"`
	TotalMem  string `json:"total-memory"`
	Uptime    string `json:"uptime"`
	Version   string `json:"version"` // "7.16.1 (stable)"
}

func (r routerResource) version() string { v, _, _ := strings.Cut(r.Version, " "); return v }

type routerInterface struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Comment  string `json:"comment"`
	MAC      string `json:"mac-address"`
	Running  string `json:"running"`
	Disabled string `json:"disabled"`
	Dynamic  string `json:"dynamic"`
	Rx       string `json:"rx-byte"`
	Tx       string `json:"tx-byte"`
	RxErr    string `json:"rx-error"`
	TxErr    string `json:"tx-error"`
}

func num(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }

func (r *routerOS) Poll(ctx context.Context) ([]Sample, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var res routerResource
	if err := r.get(ctx, "system/resource", &res); err != nil {
		return nil, err
	}
	if res.Version == "" {
		return nil, errors.New("this doesn't look like a RouterOS device")
	}
	var ifs []routerInterface
	if err := r.get(ctx, "interface", &ifs); err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Sub(r.slowAt) > routerSlowEvery {
		s, err := r.readSlow(ctx)
		if err != nil {
			return nil, err
		}
		r.slow, r.slowAt = s, now
	}

	up := parseUptime(res.Uptime)
	total, disk := num(res.TotalMem), num(res.TotalDisk)
	m := proto.Metrics{
		TS: now.Unix(), Uptime: uint64(up.Seconds()), CPUPercent: float64(num(res.CPULoad)),
		MemTotal: total, MemUsed: total - min(num(res.FreeMem), total),
		Lacks: []string{proto.LacksSwap, proto.LacksLoad, proto.LacksProcs},
	}
	m.MemPercent = percent(m.MemUsed, total)
	if disk > 0 {
		used := disk - min(num(res.FreeDisk), disk)
		m.Disks = []proto.DiskUsage{{Mount: "Internal storage", Total: disk, Used: used, Percent: percent(used, disk)}}
	}
	bytes := map[string][2]uint64{}
	for _, f := range ifs {
		// Leave out the loopback, and the interface that RouterOS makes for each
		// client of a VPN or PPPoE server.
		if f.Type == "loopback" || f.Dynamic == "true" && strings.HasSuffix(f.Type, "-in") {
			continue
		}
		m.Interfaces = append(m.Interfaces, proto.InterfaceStats{
			Name: f.Name, Type: f.Type, Comment: f.Comment, MAC: f.MAC,
			Up: f.Running == "true", Disabled: f.Disabled == "true", Errors: num(f.RxErr) + num(f.TxErr),
		})
		bytes[f.Name] = [2]uint64{num(f.Rx), num(f.Tx)}
	}
	m.Interfaces = limitInterfaces(m.Interfaces)
	r.rates.rates(now, m.Interfaces, bytes, 0)
	if !setTraffic(&m, r.opt.TrafficInterface, r.slow.wan) {
		return nil, fmt.Errorf("the router has no interface named %q", r.opt.TrafficInterface)
	}

	supports := []string{proto.JobScan}
	if r.opt.AllowChanges {
		supports = append(supports, proto.JobPatch, proto.JobReboot)
	}
	cores, _ := strconv.Atoi(res.CPUCount)
	return []Sample{{Metrics: m, Info: proto.SystemInfo{
		Hostname: r.slow.name, OS: proto.ConnRouterOS, Platform: "RouterOS", PlatformFamily: "mikrotik", PlatformVersion: res.version(),
		Arch: res.Arch, PkgManager: proto.ConnRouterOS, PatchPolicy: proto.PatchPolicyVersion,
		Model: orElse(r.slow.model, res.Board), Serial: r.slow.serial,
		CPUModel: res.CPU, CPUCores: cores, MemTotal: total, BootTime: now.Add(-up).Unix(), IPs: r.slow.ips, Supports: supports,
	}}}, nil
}

func (r *routerOS) readSlow(ctx context.Context) (s routerSlow, err error) {
	var id struct{ Name string }
	if err := r.get(ctx, "system/identity", &id); err != nil {
		return s, err
	}
	s.name = id.Name
	b, err := r.routerboard(ctx)
	if err != nil {
		return s, err
	}
	s.model, s.serial = b.Model, b.Serial
	var addrs []struct {
		Address   string `json:"address"`
		Disabled  string `json:"disabled"`
		Invalid   string `json:"invalid"`
		Interface string `json:"actual-interface"`
	}
	if err := r.get(ctx, "ip/address", &addrs); err != nil {
		return s, err
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.Address); err == nil && a.Disabled != "true" && a.Invalid != "true" && !p.Addr().IsLoopback() {
			s.ips = append(s.ips, p.Addr().String())
		}
	}
	var routes []struct {
		Active    string `json:"active"`
		Table     string `json:"routing-table"`
		Gateway   string `json:"gateway"`
		Immediate string `json:"immediate-gw"` // "192.0.2.1%ether1"
	}
	if err := r.get(ctx, "ip/route?dst-address=0.0.0.0/0", &routes); err != nil {
		return s, err
	}
	for _, x := range routes {
		if x.Active != "true" || x.Table != "" && x.Table != "main" {
			continue
		}
		gw, _, _ := strings.Cut(orElse(x.Immediate, x.Gateway), ",") // several with ECMP
		if _, name, ok := strings.Cut(gw, "%"); ok {
			gw = name
		}
		s.wan = gw // a point-to-point interface such as pppoe-out1 is its own gateway
		break
	}
	return s, nil
}

func orElse(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

type routerboard struct {
	Model   string `json:"model"`
	Serial  string `json:"serial-number"`
	Current string `json:"current-firmware"`
	Upgrade string `json:"upgrade-firmware"`
}

// routerboard is empty on virtual machines and PCs, which don't have the menu.
func (r *routerOS) routerboard(ctx context.Context) (b routerboard, err error) {
	err = r.get(ctx, "system/routerboard", &b)
	var ae *apiError
	if errors.As(err, &ae) && ae.status == http.StatusBadRequest {
		err = nil
	}
	return b, err
}

var uptimeRe = regexp.MustCompile(`(\d+)([wdhms])`)

// parseUptime reads "1w2d3h4m5s".
func parseUptime(s string) time.Duration {
	var d time.Duration
	for _, m := range uptimeRe.FindAllStringSubmatch(s, -1) {
		n, _ := strconv.Atoi(m[1])
		d += time.Duration(n) * map[string]time.Duration{"w": 7 * 24 * time.Hour, "d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second}[m[2]]
	}
	return d
}

// routerUpdate is /system/package/update.
type routerUpdate struct {
	Channel   string `json:"channel"`
	Installed string `json:"installed-version"`
	Latest    string `json:"latest-version"`
	Status    string `json:"status"`
}

func (u routerUpdate) failed() bool {
	s := strings.ToLower(u.Status)
	return strings.Contains(s, "error") || strings.Contains(s, "not enough") || strings.Contains(s, "failed")
}

// routerNewer reports whether version a is newer than b. Betas and release
// candidates come before the release: 7.17beta4, 7.17rc1, 7.17.
func routerNewer(a, b string) bool {
	order := strings.NewReplacer("alpha", "~alpha", "beta", "~beta", "rc", "~rc")
	return vercmp.Deb(order.Replace(a), order.Replace(b)) > 0
}

func (r *routerOS) Scan(ctx context.Context, _ string) ([]proto.Update, error) {
	// The answer lists every step; the last one is the outcome.
	var steps []routerUpdate
	if err := r.post(ctx, "system/package/update/check-for-updates", &steps); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && strings.Contains(ae.msg, "isn't allowed") {
			return nil, errors.New("the user isn't allowed to check for updates: its group also needs the policies write and policy")
		}
		return nil, fmt.Errorf("check for updates: %w", err)
	}
	if len(steps) == 0 {
		return nil, errors.New("check for updates: the router gave no result")
	}
	u := steps[len(steps)-1]
	if u.failed() || u.Latest == "" {
		return nil, fmt.Errorf("check for updates: %s", orElse(u.Status, "the router gave no result"))
	}
	ups := []proto.Update{}
	// The channel may hold an older version than the installed one, for example
	// after trying a beta. Installing that would be a downgrade.
	if routerNewer(u.Latest, u.Installed) {
		ups = append(ups, proto.Update{ID: updRouterOS, Name: "RouterOS", CurrentVersion: u.Installed, NewVersion: u.Latest, Repo: u.Channel, Severity: "unspecified"})
	}
	b, err := r.routerboard(ctx)
	if err != nil {
		return nil, err
	}
	if b.Upgrade != "" && b.Upgrade != b.Current {
		ups = append(ups, proto.Update{ID: updRouterBOOT, Name: "RouterBOOT firmware", Title: "Boot loader that came with the installed RouterOS version",
			CurrentVersion: b.Current, NewVersion: b.Upgrade, Severity: "unspecified"})
	}
	return ups, nil
}

func (r *routerOS) Patch(ctx context.Context, key string, p proto.PatchParams, out io.Writer) (bool, error) {
	if !r.opt.AllowChanges {
		return false, ErrReadOnly
	}
	if p.Reboot == proto.RebootNever {
		return false, errors.New("updating RouterOS always restarts the router, which this deployment doesn't allow")
	}
	fresh, err := r.Scan(ctx, key)
	if err != nil {
		return false, err
	}
	ids, left, err := pkgmgr.SelectUpdates(p, fresh)
	if err != nil {
		return false, err
	}
	if len(left) > 0 {
		fmt.Fprintf(out, "Left out by patch rules:\n  %s\n", strings.Join(left, "\n  "))
	}
	if len(ids) == 0 {
		if len(left) > 0 && p.Policy.Mode == proto.PatchSelected {
			return false, fmt.Errorf("%d selected update(s) not installed because of patch rules", len(left))
		}
		fmt.Fprintln(out, "Nothing to install.")
		return false, nil
	}
	boot, err := r.bootTime(ctx)
	if err != nil {
		return false, err
	}
	// The boot loader first: it takes effect with the restart that follows.
	if slices.Contains(ids, updRouterBOOT) {
		fmt.Fprintln(out, "Writing the RouterBOOT firmware.")
		if err := r.post(ctx, "system/routerboard/upgrade", nil); err != nil {
			return false, fmt.Errorf("RouterBOOT firmware: %w", err)
		}
	}
	target := ""
	if i := slices.IndexFunc(fresh, func(u proto.Update) bool { return u.ID == updRouterOS }); i >= 0 && slices.Contains(ids, updRouterOS) {
		target = fresh[i].NewVersion
		fmt.Fprintf(out, "Installing RouterOS %s over %s. The router restarts by itself.\n", target, fresh[i].CurrentVersion)
		err = r.command(ctx, "system/package/update/install")
	} else {
		fmt.Fprintln(out, "Restarting the router.")
		err = r.command(ctx, "system/reboot")
	}
	if err != nil {
		return false, err
	}
	return r.waitForBoot(ctx, boot, target, out)
}

func (r *routerOS) Reboot(ctx context.Context, _ string, out io.Writer) error {
	if !r.opt.AllowChanges {
		return ErrReadOnly
	}
	boot, err := r.bootTime(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Restarting the router.")
	if err := r.command(ctx, "system/reboot"); err != nil {
		return err
	}
	_, err = r.waitForBoot(ctx, boot, "", out)
	return err
}

// command runs something that restarts the router. The connection may well
// break before the answer arrives, so only an error from the router counts.
func (r *routerOS) command(ctx context.Context, path string) error {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var steps []routerUpdate
	err := r.post(cctx, path, &steps)
	var ae *apiError
	if errors.As(err, &ae) {
		if strings.Contains(ae.msg, "isn't allowed") {
			return errors.New("the user isn't allowed to restart the router: its group also needs the policy reboot")
		}
		if ae.status != http.StatusBadRequest || !strings.Contains(strings.ToLower(ae.msg), "timeout") {
			return ae
		}
	}
	if len(steps) > 0 && steps[len(steps)-1].failed() {
		return errors.New(steps[len(steps)-1].Status)
	}
	return ctx.Err()
}

func (r *routerOS) bootTime(ctx context.Context) (time.Time, error) {
	var res routerResource
	if err := r.get(ctx, "system/resource", &res); err != nil {
		return time.Time{}, err
	}
	return time.Now().Add(-parseUptime(res.Uptime)), nil
}

// waitForBoot returns once the router has started again, and runs the version
// if one is given.
func (r *routerOS) waitForBoot(ctx context.Context, boot time.Time, version string, out io.Writer) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, routerRebootWait)
	defer cancel()
	last := ""
	for sleep(ctx, r.interval) {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		var res routerResource
		err := r.get(cctx, "system/resource", &res)
		var u routerUpdate
		if err == nil && version != "" {
			_ = r.get(cctx, "system/package/update", &u)
		}
		cancel()
		if err != nil {
			continue // restarting
		}
		if time.Now().Add(-parseUptime(res.Uptime)).Sub(boot) > 10*time.Second {
			if version != "" && res.version() != version {
				return true, fmt.Errorf("the router restarted but still runs RouterOS %s. Its log may say why", res.version())
			}
			fmt.Fprintf(out, "The router is back and runs RouterOS %s.\n", res.version())
			return true, nil
		}
		if u.Status != "" && u.Status != last {
			last = u.Status
			fmt.Fprintln(out, u.Status)
			if u.failed() {
				return false, errors.New(u.Status)
			}
		}
	}
	return false, fmt.Errorf("the router didn't come back within %d minutes", int(routerRebootWait.Minutes()))
}
