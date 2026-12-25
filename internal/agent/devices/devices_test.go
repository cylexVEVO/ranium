package devices

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"ranium/internal/proto"
)

func conn(typ string, srv *httptest.Server, o proto.ConnectionOptions) proto.Connection {
	return proto.Connection{ID: "c", Type: typ, Address: strings.TrimPrefix(srv.URL, "https://"), Options: o}
}

// fakeRouter behaves like RouterOS 7.16.1 did in a virtual machine.
type fakeRouter struct {
	mu            sync.Mutex
	version       string
	latest        string
	boot          time.Time
	rx            uint64
	board         bool
	broken        bool // an install leaves the version as it is
	firmware      string
	noPermission  bool
	installStatus string
	calls         []string
}

func (f *fakeRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fail := func(status int, detail string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"detail":%q,"error":%d,"message":"Bad Request"}`, detail, status)
	}
	if u, p, _ := r.BasicAuth(); u != "ranium" || p != "secret" {
		w.WriteHeader(401)
		io.WriteString(w, `{"error":401,"message":"Unauthorized"}`)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/rest/")
	if r.Method != "GET" {
		f.calls = append(f.calls, path)
		if f.noPermission {
			fail(500, "not enough permissions (9)")
			return
		}
	}
	up := time.Since(f.boot)
	switch path {
	case "system/resource":
		fmt.Fprintf(w, `{"architecture-name":"arm64","board-name":"RB5009","cpu":"ARM64","cpu-count":"4","cpu-load":"7","free-hdd-space":"250","total-hdd-space":"1000","free-memory":"400","total-memory":"1000","uptime":"%dh%dm%ds","version":"%s (stable)"}`,
			int(up.Hours()), int(up.Minutes())%60, int(up.Seconds())%60, f.version)
	case "interface":
		f.rx += 1000
		fmt.Fprintf(w, `[{"name":"ether1","type":"ether","mac-address":"AA:BB","running":"true","disabled":"false","rx-byte":"%d","tx-byte":"5","rx-error":"1","tx-error":"2","comment":"WAN"},
		 {"name":"ether2","type":"ether","running":"false","disabled":"true","rx-byte":"0","tx-byte":"0"},
		 {"name":"lo","type":"loopback","running":"true"},{"name":"<pppoe-bob>","type":"pppoe-in","dynamic":"true","running":"true"}]`, f.rx)
	case "system/identity":
		io.WriteString(w, `{"name":"gw"}`)
	case "system/routerboard":
		if !f.board {
			fail(400, "no such command or directory (routerboard)")
			return
		}
		fmt.Fprintf(w, `{"model":"RB5009UG","serial-number":"HX1","current-firmware":"%s","upgrade-firmware":"%s"}`, f.firmware, f.version)
	case "ip/address":
		io.WriteString(w, `[{"address":"10.0.0.1/24","disabled":"false"},{"address":"10.9.0.1/24","disabled":"true"}]`)
	case "ip/route":
		io.WriteString(w, `[{"active":"false","gateway":"ether2"},{"active":"true","routing-table":"vrf","gateway":"ether2"},{"active":"true","routing-table":"main","gateway":"192.0.2.1","immediate-gw":"192.0.2.1%ether1"}]`)
	case "system/package/update/check-for-updates":
		fmt.Fprintf(w, `[{"status":"finding out latest version..."},{"channel":"stable","installed-version":"%s","latest-version":"%s","status":"New version is available"}]`, f.version, f.latest)
	case "system/package/update/install":
		if f.installStatus != "" {
			fmt.Fprintf(w, `[{"status":%q}]`, f.installStatus)
			return
		}
		if !f.broken {
			f.version = f.latest
		}
		f.boot = time.Now()
		panic(http.ErrAbortHandler) // the connection breaks
	case "system/routerboard/upgrade":
		f.firmware = f.version
		io.WriteString(w, `[]`)
	case "system/reboot":
		f.boot = time.Now()
		io.WriteString(w, `[]`)
	case "system/package/update":
		io.WriteString(w, `{}`)
	default:
		fail(400, "no such command")
	}
}

func newRouter(t *testing.T, o proto.ConnectionOptions) (*fakeRouter, *routerOS) {
	f := &fakeRouter{version: "7.16.1", latest: "7.17", firmware: "7.16.1", boot: time.Now().Add(-26 * time.Hour)}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	r := newRouterOS(conn(proto.ConnRouterOS, srv, o), proto.ConnectionSecret{Username: "ranium", Password: "secret"}, NewPin("", nil))
	r.interval = 10 * time.Millisecond
	return f, r
}

func TestRouterOSPoll(t *testing.T) {
	f, r := newRouter(t, proto.ConnectionOptions{})
	ctx := context.Background()
	if _, err := r.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	r.rates.at = r.rates.at.Add(-10 * time.Second)
	got, err := r.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	i, m := got[0].Info, got[0].Metrics
	if i.Hostname != "gw" || i.Model != "RB5009" || i.PlatformVersion != "7.16.1" || !slices.Equal(i.IPs, []string{"10.0.0.1"}) || !slices.Equal(i.Supports, []string{proto.JobScan}) {
		t.Errorf("info = %+v", i)
	}
	if m.CPUPercent != 7 || m.MemPercent != 60 || m.MaxDiskPercent() != 75 || m.Uptime/3600 != 26 {
		t.Errorf("metrics = %+v", m)
	}
	if len(m.Interfaces) != 2 || !m.Interfaces[0].Traffic || m.Interfaces[0].Errors != 3 || !m.Interfaces[1].Disabled {
		t.Errorf("interfaces = %+v", m.Interfaces)
	}
	if m.NetRxBps < 90 || m.NetRxBps > 101 || m.NetTxBps != 0 {
		t.Errorf("traffic = %v, %v", m.NetRxBps, m.NetTxBps)
	}

	r.opt.TrafficInterface = "ether9"
	if _, err := r.Poll(ctx); err == nil || !strings.Contains(err.Error(), "ether9") {
		t.Errorf("missing interface: %v", err)
	}
	bad := newRouterOS(proto.Connection{Address: strings.TrimPrefix(r.api.base, "https://")}, proto.ConnectionSecret{Username: "x"}, NewPin("", nil))
	if _, err := bad.Poll(ctx); err == nil || !strings.Contains(err.Error(), "refused the login") {
		t.Errorf("bad login: %v", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("polling changed something: %v", f.calls)
	}
}

func TestRouterOSScan(t *testing.T) {
	f, r := newRouter(t, proto.ConnectionOptions{})
	ids := func() (out []string) {
		t.Helper()
		ups, err := r.Scan(context.Background(), "")
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range ups {
			out = append(out, u.ID+" "+u.NewVersion)
		}
		return out
	}
	if got := ids(); !slices.Equal(got, []string{"routeros 7.17"}) {
		t.Errorf("updates = %v", got)
	}
	f.board, f.firmware, f.latest = true, "7.10", "7.16.1"
	if got := ids(); !slices.Equal(got, []string{"routerboot 7.16.1"}) {
		t.Errorf("updates = %v", got)
	}
	f.board, f.version, f.latest = false, "7.18beta2", "7.17.2" // a beta on the stable channel
	if got := ids(); len(got) != 0 {
		t.Errorf("offered a downgrade: %v", got)
	}
	f.noPermission = true
	if _, err := r.Scan(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "write and policy") {
		t.Errorf("no permission: %v", err)
	}
}

func TestRouterNewer(t *testing.T) {
	order := []string{"7.9.2", "7.16", "7.16.1", "7.17beta2", "7.17beta10", "7.17rc1", "7.17", "7.17.1", "7.25.3"}
	for i := range order {
		for j := range order {
			if routerNewer(order[i], order[j]) != (i > j) {
				t.Errorf("%s newer than %s: %v", order[i], order[j], i <= j)
			}
		}
	}
}

func TestRouterOSPatch(t *testing.T) {
	all := proto.PatchParams{Mode: proto.PatchAll}
	ctx := context.Background()

	f, r := newRouter(t, proto.ConnectionOptions{})
	if _, err := r.Patch(ctx, "", all, io.Discard); err != ErrReadOnly {
		t.Errorf("read-only patch: %v", err)
	}
	if err := r.Reboot(ctx, "", io.Discard); err != ErrReadOnly {
		t.Errorf("read-only reboot: %v", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("read-only connection made changes: %v", f.calls)
	}

	allow := proto.ConnectionOptions{AllowChanges: true}
	f, r = newRouter(t, allow)
	never := all
	never.Reboot = proto.RebootNever
	if _, err := r.Patch(ctx, "", never, io.Discard); err == nil || len(f.calls) != 0 {
		t.Errorf("patched although restarts aren't allowed: %v, %v", err, f.calls)
	}
	f.board, f.firmware = true, "7.10"
	if rebooted, err := r.Patch(ctx, "", all, io.Discard); err != nil || !rebooted || f.version != "7.17" {
		t.Errorf("patch: %v, %v, now %s", rebooted, err, f.version)
	}
	if want := []string{"system/package/update/check-for-updates", "system/routerboard/upgrade", "system/package/update/install"}; !slices.Equal(f.calls, want) {
		t.Errorf("calls = %v", f.calls)
	}

	f, r = newRouter(t, allow)
	f.latest = f.version
	if rebooted, err := r.Patch(ctx, "", all, io.Discard); err != nil || rebooted {
		t.Errorf("nothing to do: %v, %v", rebooted, err)
	}

	f, r = newRouter(t, allow)
	f.broken = true
	if _, err := r.Patch(ctx, "", all, io.Discard); err == nil || !strings.Contains(err.Error(), "still runs RouterOS 7.16.1") {
		t.Errorf("failed install: %v", err)
	}

	f, r = newRouter(t, allow)
	f.installStatus = "ERROR: not enough disk space"
	if rebooted, err := r.Patch(ctx, "", all, io.Discard); err == nil || rebooted || !strings.Contains(err.Error(), "disk space") {
		t.Errorf("refused install: %v, %v", rebooted, err)
	}

	f, r = newRouter(t, allow)
	if err := r.Reboot(ctx, "", io.Discard); err != nil || time.Since(f.boot) > time.Minute {
		t.Errorf("reboot: %v", err)
	}
}

func TestPin(t *testing.T) {
	_, r := newRouter(t, proto.ConnectionOptions{})
	saved := ""
	r = newRouterOS(proto.Connection{Address: strings.TrimPrefix(r.api.base, "https://")}, proto.ConnectionSecret{Username: "ranium", Password: "secret"}, NewPin("", func(v string) { saved = v }))
	if _, err := r.Poll(context.Background()); err != nil || len(saved) != 64 {
		t.Fatalf("first contact: %v, pin %q", err, saved)
	}
	for pin, ok := range map[string]bool{saved: true, strings.Repeat("0", 64): false, Verified: false} {
		sent := false
		p := newRouterOS(proto.Connection{Address: strings.TrimPrefix(r.api.base, "https://")}, proto.ConnectionSecret{Username: "ranium", Password: "secret"}, NewPin(pin, func(string) { t.Error("a stored pin was replaced") }))
		auth := p.api.auth
		p.api.auth = func(q *http.Request) { auth(q); sent = true }
		_, err := p.Poll(context.Background())
		if (err == nil) != ok || !ok && !strings.Contains(err.Error(), "certificate has changed") {
			t.Errorf("pin %.8s: %v (request built: %v)", pin, err, sent)
		}
	}
}

func TestUniFi(t *testing.T) {
	var actions []string
	devs := make([]string, 0, 201)
	dev := func(id, state string) string {
		return fmt.Sprintf(`{"id":%q,"macAddress":"AA:00:00:00:00:%s","ipAddress":"10.0.0.9","name":"AP %s","model":"U6 Pro","state":%q,"firmwareVersion":"6.6.55","firmwareUpdatable":true,"features":["accessPoint"]}`, id, id, id, state)
	}
	devs = append(devs, dev("01", "ONLINE"), dev("02", "OFFLINE"))
	for i := range 199 {
		devs = append(devs, dev(fmt.Sprint(i+10), "OFFLINE"))
	}
	devs = append(devs, dev("03", "ONLINE")) // on the second page
	self := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "key" {
			w.WriteHeader(401)
			return
		}
		prefix := "/proxy/network/integration/v1/"
		if self {
			prefix = "/integration/v1/"
		}
		path, ok := strings.CutPrefix(r.URL.Path, prefix)
		page := func(items []string) {
			var off, lim int
			fmt.Sscan(r.URL.Query().Get("offset"), &off)
			fmt.Sscan(r.URL.Query().Get("limit"), &lim)
			end := min(off+lim, len(items))
			fmt.Fprintf(w, `{"offset":%d,"limit":%d,"count":%d,"totalCount":%d,"data":[%s]}`, off, lim, end-off, len(items), strings.Join(items[off:end], ","))
		}
		switch {
		case !ok:
			w.WriteHeader(404)
		case path == "info":
			io.WriteString(w, `{"applicationVersion":"9.1.0"}`)
		case path == "sites":
			page([]string{`{"id":"s1","name":"Home"}`})
		case path == "sites/s1/devices":
			page(devs)
		case path == "sites/s1/clients":
			page([]string{`{"uplinkDeviceId":"01"}`, `{"uplinkDeviceId":"01"}`, `{"uplinkDeviceId":"03"}`})
		case path == "sites/s1/devices/01/statistics/latest":
			io.WriteString(w, `{"uptimeSec":3600,"cpuUtilizationPct":12.34,"memoryUtilizationPct":50,"loadAverage1Min":0.5,"uplink":{"rxRateBps":8000,"txRateBps":800},"interfaces":{"radios":[{"frequencyGHz":2.4,"txRetriesPct":3},{"frequencyGHz":5}]}}`)
		case path == "sites/s1/devices/03/statistics/latest":
			io.WriteString(w, `{}`)
		case path == "sites/s1/devices/01/actions" && r.Method == "POST":
			b, _ := io.ReadAll(r.Body)
			actions = append(actions, string(b))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	open := func(key string, o proto.ConnectionOptions) *uniFi {
		return newUniFi(conn(proto.ConnUniFi, srv, o), proto.ConnectionSecret{APIKey: key}, NewPin("", nil))
	}
	if _, err := open("no", proto.ConnectionOptions{}).Poll(ctx); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Errorf("bad key: %v", err)
	}
	if _, err := open("key", proto.ConnectionOptions{Site: "Office"}).Poll(ctx); err == nil || !strings.Contains(err.Error(), "Office") {
		t.Errorf("unknown site: %v", err)
	}
	for _, self = range []bool{false, true} {
		u := open("key", proto.ConnectionOptions{Site: "home", AllowChanges: true})
		got, err := u.Poll(ctx)
		if err != nil || len(got) != 2 {
			t.Fatalf("%d devices, %v", len(got), err)
		}
		a, b := got[0], got[1]
		if a.Key != "aa:00:00:00:00:01" || a.Info.Hostname != "AP 01" || a.Metrics.CPUPercent != 12.3 || *a.Metrics.Clients != 2 || a.Metrics.NetRxBps != 1000 || a.Metrics.NetTxBps != 100 || len(a.Metrics.Radios) != 2 || a.Metrics.Radios[0].Band != "2.4 GHz" {
			t.Errorf("device = %+v", a)
		}
		for _, k := range []string{proto.LacksCPU, proto.LacksMem, proto.LacksNet} {
			if !slices.Contains(b.Metrics.Lacks, k) || slices.Contains(a.Metrics.Lacks, k) {
				t.Errorf("lacks: %v and %v", a.Metrics.Lacks, b.Metrics.Lacks)
			}
		}
		if ups, err := u.Scan(ctx, a.Key); err != nil || len(ups) != 1 || ups[0].NewVersion != "" {
			t.Errorf("updates = %+v, %v", ups, err)
		}
		if err := u.Reboot(ctx, "aa:00:00:00:00:02", io.Discard); err == nil {
			t.Error("restarted an offline device")
		}
	}
	u := open("key", proto.ConnectionOptions{AllowChanges: true})
	if _, err := u.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := u.Reboot(ctx, "aa:00:00:00:00:01", io.Discard); err != nil || !slices.Equal(actions, []string{`{"action":"RESTART"}`}) {
		t.Errorf("restart: %v, %v", err, actions)
	}
	u.opt.AllowChanges = false
	if err := u.Reboot(ctx, "aa:00:00:00:00:01", io.Discard); err != ErrReadOnly {
		t.Errorf("read-only restart: %v", err)
	}
}

// fakeSNMP holds values by OID.
type fakeSNMP map[string]any

func (f fakeSNMP) pdu(v any) gosnmp.SnmpPDU {
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(x, "oid:") {
			return gosnmp.SnmpPDU{Type: gosnmp.ObjectIdentifier, Value: "." + x[4:]}
		}
		if strings.HasPrefix(x, "ip:") {
			return gosnmp.SnmpPDU{Type: gosnmp.IPAddress, Value: x[3:]}
		}
		return gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte(x)}
	}
	return gosnmp.SnmpPDU{Type: gosnmp.Counter64, Value: uint64(v.(int))}
}

func (f fakeSNMP) get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	for _, o := range oids {
		if v, ok := f[o]; ok {
			out[o] = f.pdu(v)
		}
	}
	return out, nil
}

func (f fakeSNMP) walk(oid string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	for o, v := range f {
		if rest, ok := strings.CutPrefix(o, oid+"."); ok {
			out[rest] = f.pdu(v)
		}
	}
	return out, nil
}
func (fakeSNMP) close() {}

func pollSNMP(t *testing.T, s *snmp, f fakeSNMP) Sample {
	t.Helper()
	s.dial = func(context.Context) (snmpConn, error) { return f, nil }
	got, err := s.Poll(context.Background())
	if err != nil || len(got) != 1 {
		t.Fatalf("poll: %v, %v", got, err)
	}
	return got[0]
}

func TestSNMPAccessPoint(t *testing.T) { // UniFi firmware: net-snmp memory, 32-bit counters
	f := fakeSNMP{
		oidDescr: "UAP-AC-Pro 6.6.55", oidName: "ap", oidUptime: 360000, oidUniFiModel: "UAP-AC-Pro", oidUniFiVersion: "6.6.55",
		oidUCDTotal: 1000, oidUCDAvail: 300, oidUCDBuffers: 50, oidUCDCached: 150, oidUCDIdle: 80, oidUCDLoad1: "0.25",
		oidUniFiStations + ".1": 3, oidUniFiStations + ".2": 4,
		oidIfDescr + ".1": "lo", oidIfType + ".1": 24, oidIfDescr + ".2": "eth0", oidIfType + ".2": 6, oidIfOper + ".2": 1, oidIfAdmin + ".2": 1, oidIfSpeed + ".2": 1000000000,
		oidIfMAC + ".2": "\x01\x02\x03\x04\x05\x06", oidIfIn + ".2": 1<<32 - 500, oidIfOut + ".2": 9000,
		oidIPIndex + ".10.0.0.5": 2, oidIPMask + ".10.0.0.5": "ip:255.255.255.0", oidRouteHop: "ip:10.0.0.1",
	}
	// The route row is a complete OID: a walk below it gives the value itself.
	f[oidRouteHop+".0"] = f[oidRouteHop]
	s := &snmp{}
	pollSNMP(t, s, f)
	s.rates.at = s.rates.at.Add(-10 * time.Second)
	f[oidIfIn+".2"], f[oidIfOut+".2"] = 500, 10 // one wrapped, the other started over
	got := pollSNMP(t, s, f)
	i, m := got.Info, got.Metrics
	if i.Hostname != "ap" || i.Platform != "UniFi" || i.Model != "UAP-AC-Pro" || i.PlatformVersion != "6.6.55" || len(i.Supports) != 0 {
		t.Errorf("info = %+v", i)
	}
	if m.MemPercent != 50 || m.CPUPercent != 20 || m.Load1 != 0.25 || *m.Clients != 7 || m.Uptime != 3600 {
		t.Errorf("metrics = %+v", m)
	}
	if len(m.Interfaces) != 1 || m.Interfaces[0].MAC != "01:02:03:04:05:06" || m.Interfaces[0].Speed != 1e9 || !m.Interfaces[0].Traffic {
		t.Errorf("interfaces = %+v", m.Interfaces)
	}
	if m.NetRxBps < 99 || m.NetRxBps > 100 || m.NetTxBps != 0 {
		t.Errorf("traffic = %v, %v", m.NetRxBps, m.NetTxBps)
	}
	if !slices.Contains(m.Lacks, proto.LacksDisks) {
		t.Errorf("lacks = %v", m.Lacks)
	}
}

func TestSNMPHostResources(t *testing.T) {
	f := fakeSNMP{
		oidDescr: "RouterOS CHR", oidName: "chr", oidUptime: 100,
		oidCPULoad + ".1": 10, oidCPULoad + ".2": 20,
		oidStorageType + ".1": "oid:" + typeStorageRAM, oidStorageName + ".1": "main memory", oidStorageUnit + ".1": 1024, oidStorageSize + ".1": 100, oidStorageUsed + ".1": 25,
		oidStorageType + ".2": "oid:" + typeStorageFixed, oidStorageName + ".2": "system disk", oidStorageUnit + ".2": 1024, oidStorageSize + ".2": 200, oidStorageUsed + ".2": 150,
	}
	m := pollSNMP(t, &snmp{}, f).Metrics
	if m.CPUPercent != 15 || m.MemPercent != 25 || m.MaxDiskPercent() != 75 || m.Disks[0].Mount != "system disk" {
		t.Errorf("metrics = %+v", m)
	}
	if want := []string{proto.LacksSwap, proto.LacksProcs, proto.LacksLoad, proto.LacksNet}; !reflect.DeepEqual(m.Lacks, want) {
		t.Errorf("lacks = %v", m.Lacks)
	}
	if _, err := json.Marshal(m); err != nil {
		t.Error(err)
	}
	s := &snmp{opt: proto.ConnectionOptions{TrafficInterface: "x"}, dial: func(context.Context) (snmpConn, error) { return f, nil }}
	if _, err := s.Poll(context.Background()); err == nil {
		t.Error("a missing interface wasn't reported")
	}
}
