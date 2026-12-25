package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"ranium/internal/proto"
)

// relayRig is a server with agents that can act as relays.
type relayRig struct {
	t      *testing.T
	s      *Server
	cookie string
}

type testRelay struct{ id, token, pub, priv string }

func newRelayRig(t *testing.T) *relayRig {
	s := newTestServer(t)
	tok, err := s.st.CreateSession("admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &relayRig{t, s, tok}
}

func (g *relayRig) call(method, path, token, device string, body, out any) int {
	g.t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, strings.NewReader(string(b)))
	if token == "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: g.cookie})
		r.Header.Set("X-Ranium", "1")
	} else {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if device != "" {
		r.Header.Set(proto.DeviceHeader, device)
	}
	w := httptest.NewRecorder()
	g.s.ServeHTTP(w, r)
	if w.Code == 200 && out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			g.t.Fatalf("%s: %v: %s", path, err, w.Body)
		}
	}
	return w.Code
}

func (g *relayRig) ok(method, path, token, device string, body, out any) {
	g.t.Helper()
	if code := g.call(method, path, token, device, body, out); code != 200 {
		g.t.Fatalf("%s %s: status %d", method, path, code)
	}
}

func (g *relayRig) relay(name string) testRelay {
	g.t.Helper()
	id, tok, err := g.s.st.Enroll("machine-"+name, name)
	if err != nil {
		g.t.Fatal(err)
	}
	r := testRelay{id: id, token: tok}
	r.pub, r.priv, _ = proto.NewRelayKey()
	g.ok("POST", "/api/agent/checkin", tok, "", proto.CheckinRequest{Info: proto.SystemInfo{Hostname: name, OS: "linux", PkgManager: "apt", PatchPolicy: proto.PatchPolicyVersion, Relay: 1, RelayKey: r.pub}}, nil)
	return r
}

func (g *relayRig) connect(r testRelay, typ, addr string) string {
	g.t.Helper()
	cred := map[string]string{"username": "u", "password": "hunter22", "api_key": "k"}
	var c struct{ ID string }
	g.ok("POST", "/api/connections", "", "", map[string]any{"type": typ, "address": addr, "relay_id": r.id, "credentials": cred, "options": map[string]any{"allow_changes": true}}, &c)
	return c.ID
}

// device enrolls a device and checks in for it.
func (g *relayRig) device(r testRelay, conn, key, name string, info proto.SystemInfo, m proto.Metrics) string {
	g.t.Helper()
	var e proto.DeviceEnrollResponse
	g.ok("POST", "/api/agent/relay/enroll", r.token, "", proto.DeviceEnrollRequest{ConnectionID: conn, Key: key, Hostname: name}, &e)
	info.Hostname = name
	g.ok("POST", "/api/agent/checkin", r.token, e.EndpointID, proto.CheckinRequest{Info: info, Metrics: m}, nil)
	return e.EndpointID
}

var routerInfo = proto.SystemInfo{OS: proto.ConnRouterOS, PkgManager: proto.ConnRouterOS, PatchPolicy: proto.PatchPolicyVersion, Supports: []string{proto.JobScan, proto.JobPatch, proto.JobReboot}}
var routerUpdates = proto.InventoryReport{Updates: []proto.Update{{ID: "routeros", Name: "RouterOS", CurrentVersion: "7.16", NewVersion: "7.17"}}}

func (g *relayRig) router(r testRelay, name string) string {
	g.t.Helper()
	id := g.device(r, g.connect(r, proto.ConnRouterOS, name+".lan"), "", name, routerInfo, proto.Metrics{CPUPercent: 5})
	g.ok("POST", "/api/agent/inventory", r.token, id, routerUpdates, nil)
	return id
}

func TestParseAddress(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.88.1": "192.168.88.1", " router.lan:8443 ": "router.lan:8443", "https://10.0.0.1/network/": "10.0.0.1", "fe80::1": "fe80::1", "[fd00::1]:443": "[fd00::1]:443",
		"": "", "http://10.0.0.1": "", "a b": "", "host:0": "", "host:99999": "", "user@host": "", "host?x=1": "", "-x": "",
	} {
		if got, err := parseAddress(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
}

func TestConnectionCredentials(t *testing.T) {
	g := newRelayRig(t)
	a, b := g.relay("a"), g.relay("b")
	id := g.connect(a, proto.ConnRouterOS, "gw.lan")
	raw := func() string {
		var out json.RawMessage
		g.ok("GET", "/api/connections", "", "", nil, &out)
		return string(out)
	}
	if v := raw(); strings.Contains(v, "hunter22") || !strings.Contains(v, `"secret":""`) {
		t.Errorf("the console gets credentials: %s", v)
	}

	var p proto.RelayPoll
	g.ok("GET", "/api/agent/relay/poll?wait=0", a.token, "", nil, &p)
	if len(p.Connections) != 1 || strings.Contains(p.Connections[0].Secret, "hunter22") {
		t.Fatalf("poll = %+v", p)
	}
	if s, err := proto.OpenSecret(p.Connections[0], a.pub, a.priv); err != nil || s.Password != "hunter22" || s.APIKey != "" {
		t.Errorf("secret = %+v, %v", s, err)
	}
	first := p.Hash
	p = proto.RelayPoll{}
	g.ok("GET", "/api/agent/relay/poll?wait=0", b.token, "", nil, &p)
	if p.Connections != nil {
		t.Error("another relay got the connection")
	}

	put := func(m map[string]any) int { return g.call("PUT", "/api/connections/"+id, "", "", m, nil) }
	if c := put(map[string]any{"address": "evil.lan", "relay_id": a.id}); c != 400 {
		t.Errorf("address changed without credentials: %d", c)
	}
	if c := put(map[string]any{"address": "gw.lan", "relay_id": b.id}); c != 400 {
		t.Errorf("relay changed without credentials: %d", c)
	}
	g.ok("POST", "/api/agent/relay/status", a.token, "", proto.ConnectionStatus{ConnectionID: id, Devices: 1, Certificate: "verified"}, nil)
	g.ok("POST", "/api/agent/relay/status", b.token, "", proto.ConnectionStatus{ConnectionID: id, Error: "forged"}, nil)
	if c := put(map[string]any{"address": "gw.lan", "relay_id": a.id, "name": "Gateway", "options": map[string]any{"allow_changes": true}}); c != 200 {
		t.Errorf("rename: %d", c)
	}
	if v := raw(); !strings.Contains(v, `"certificate":"verified"`) || !strings.Contains(v, "Gateway") || strings.Contains(v, "forged") {
		t.Errorf("after the rename: %s", v)
	}
	g.ok("GET", "/api/agent/relay/poll?wait=0&have="+first, a.token, "", nil, &p)
	if p.Hash != first {
		t.Error("renaming restarted the connection")
	}
	put(map[string]any{"address": "gw.lan", "relay_id": a.id})
	if v := raw(); !strings.Contains(v, `"certificate":""`) {
		t.Errorf("a changed connection kept its status: %s", v)
	}
	if c := put(map[string]any{"address": "gw.lan", "relay_id": "nope"}); c != 400 {
		t.Errorf("unknown relay: %d", c)
	}
}

func TestRelayOwnsOnlyItsDevices(t *testing.T) {
	g := newRelayRig(t)
	a, b := g.relay("a"), g.relay("b")
	r := g.router(a, "gw")
	in := proto.CheckinRequest{Info: proto.SystemInfo{Hostname: "forged"}}
	for _, dev := range []string{r, a.id, "nope"} {
		if c := g.call("POST", "/api/agent/checkin", b.token, dev, in, nil); c != http.StatusGone {
			t.Errorf("relay b spoke for %s: %d", dev, c)
		}
	}
	if c := g.call("POST", "/api/agent/relay/enroll", b.token, "", proto.DeviceEnrollRequest{ConnectionID: g.s.connOf(t, r), Hostname: "x"}, nil); c != 404 {
		t.Errorf("enrolled on another relay's connection: %d", c)
	}
	tok, _ := g.s.st.Setting("enroll_token")
	if c := g.call("POST", "/api/agent/enroll", "x", "", proto.EnrollRequest{EnrollToken: tok, MachineID: deviceIDPrefix + g.s.connOf(t, r) + ":", Hostname: "x"}, nil); c == 200 {
		t.Error("an agent enrolled as a device")
	}

	// Jobs reach the relay, and only it can report on them.
	act, _, err := g.s.startAction(createActionReq{Kind: proto.JobReboot, EndpointIDs: []string{r}}, "x")
	if err != nil {
		t.Fatal(err)
	}
	var p proto.RelayPoll
	g.ok("GET", "/api/agent/relay/poll?wait=0", a.token, "", nil, &p)
	if len(p.Jobs) != 0 || p.Hash == "" {
		t.Fatalf("jobs before the relay knows its connections: %+v", p)
	}
	g.ok("GET", "/api/agent/relay/poll?wait=0&have="+p.Hash, a.token, "", nil, &p)
	if len(p.Jobs) != 1 || p.Jobs[0].EndpointID != r || p.Jobs[0].Key != "" {
		t.Fatalf("jobs = %+v", p.Jobs)
	}
	path := fmt.Sprintf("/api/agent/jobs/%d/result", p.Jobs[0].Job.ID)
	g.call("POST", path, b.token, r, proto.JobResult{Status: proto.StatusSucceeded}, nil)
	if st := jobStatuses(t, g.s.st, act.ID)[r]; st == proto.StatusSucceeded {
		t.Error("another relay finished the job")
	}
	g.ok("POST", path, a.token, r, proto.JobResult{Status: proto.StatusSucceeded}, nil)
	if st := jobStatuses(t, g.s.st, act.ID)[r]; st != proto.StatusSucceeded {
		t.Errorf("job is %s", st)
	}

	// Removing the endpoint of a router removes its connection: it would come back.
	g.ok("DELETE", "/api/endpoints/"+r, "", "", nil, nil)
	if list, _ := g.s.st.connections(0); len(list) != 0 {
		t.Error("the connection is still there")
	}
	// A device of a controller is removed by itself.
	uni := g.connect(a, proto.ConnUniFi, "unifi.lan")
	ap := g.device(a, uni, "aa", "ap", proto.SystemInfo{OS: "unifi"}, proto.Metrics{})
	sw := g.device(a, uni, "bb", "sw", proto.SystemInfo{OS: "unifi"}, proto.Metrics{})
	g.ok("DELETE", "/api/endpoints/"+ap, "", "", nil, nil)
	if list, _ := g.s.st.connections(0); len(list) != 1 {
		t.Error("the controller's connection was removed")
	}
	g.ok("DELETE", "/api/connections/"+uni, "", "", nil, nil)
	if e, _ := g.s.st.Endpoint(sw, 0); e != nil {
		t.Error("a device outlived its connection")
	}
}

func (s *Server) connOf(t *testing.T, id string) string {
	t.Helper()
	e, err := s.st.Endpoint(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	return e.ConnectionID
}

func TestRoutersAreChosenDeliberately(t *testing.T) {
	g := newRelayRig(t)
	a := g.relay("a")
	g.ok("POST", "/api/agent/inventory", a.token, "", proto.InventoryReport{Updates: []proto.Update{vim}}, nil)
	r := g.router(a, "gw")
	ap := g.device(a, g.connect(a, proto.ConnSNMP, "ap.lan"), "", "ap", proto.SystemInfo{OS: "network"}, proto.Metrics{})
	for _, id := range []string{a.id, r, ap} {
		if err := g.s.st.SetTags(id, []string{"lan"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		req  createActionReq
		want []string // endpoints with a job
		out  []string // devices reported as left out
		err  string
	}{
		{"patch everything", createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","reboot":"if_required"}`)}, []string{a.id}, []string{r}, ""},
		{"patch a tag", createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","reboot":"if_required"}`), Filter: targetFilter{Tag: "lan"}}, []string{a.id}, []string{r}, ""},
		{"patch routers", createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","reboot":"if_required"}`), Filter: targetFilter{OS: "routeros"}}, []string{r}, nil, ""},
		{"patch the router", createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","reboot":"if_required"}`), EndpointIDs: []string{r}}, []string{r}, nil, ""},
		{"patch without restart", createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","reboot":"never"}`), EndpointIDs: []string{r, a.id}}, []string{a.id}, []string{r}, ""},
		{"only the router, without restart", createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","reboot":"never"}`), EndpointIDs: []string{r}}, nil, nil, "always restart"},
		{"patch an access point", createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","reboot":"if_required"}`), EndpointIDs: []string{ap}}, nil, nil, "don't support it"},
		{"restart everything", createActionReq{Kind: proto.JobReboot}, []string{a.id}, nil, ""},
		{"restart the router", createActionReq{Kind: proto.JobReboot, EndpointIDs: []string{r, ap}}, []string{r}, nil, ""},
		{"scan everything", createActionReq{Kind: proto.JobScan}, []string{a.id, r}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			act, _, err := g.s.startAction(tc.req, "x")
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("error = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for id := range jobStatuses(t, g.s.st, act.ID) {
				got = append(got, id)
			}
			slices.Sort(got)
			slices.Sort(tc.want)
			if !slices.Equal(got, tc.want) {
				t.Errorf("jobs for %v, want %v", got, tc.want)
			}
			var out []string
			if act.LeftOut != nil {
				for _, d := range act.LeftOut.Devices {
					out = append(out, d.ID)
				}
			}
			if !slices.Equal(out, tc.out) {
				t.Errorf("left out %v, want %v", out, tc.out)
			}
			if _, err := g.s.st.db.Exec(`UPDATE jobs SET status='succeeded', finished_at=?`, now()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDeviceMetrics(t *testing.T) {
	g := newRelayRig(t)
	a := g.relay("a")
	c := g.connect(a, proto.ConnSNMP, "sw.lan")
	ifs := make([]proto.InterfaceStats, 0, 200)
	for i := range 200 {
		ifs = append(ifs, proto.InterfaceStats{Name: fmt.Sprint("port", i), RxBps: float64(i), TxBps: 1, Disabled: i == 1})
	}
	id := g.device(a, c, "", "sw", proto.SystemInfo{OS: "network", RelayKey: "x", Relay: 1}, proto.Metrics{Lacks: []string{proto.LacksCPU}, MemPercent: 40, Interfaces: ifs})
	e, err := g.s.st.Endpoint(id, 0)
	if err != nil || len(e.Metrics.Interfaces) != proto.MaxInterfaces || e.Info.RelayKey != "" {
		t.Fatalf("%d interfaces, %+v, %v", len(e.Metrics.Interfaces), e.Info, err)
	}
	pts, err := g.s.st.MetricHistory("", 0, 3600)
	if err != nil || len(pts) != 1 || pts[0].CPU != 0 || pts[0].Mem != 20 { // the relay reported 0 %
		t.Errorf("fleet = %+v, %v", pts, err)
	}
	points := func(name string) []interfacePoint {
		var out struct{ Points []interfacePoint }
		g.ok("GET", "/api/endpoints/"+id+"/interface-metrics?range=3600&name="+name, "", "", nil, &out)
		return out.Points
	}
	if p := points("port7"); len(p) != 1 || p[0].Rx != 7 {
		t.Errorf("points = %+v", p)
	}
	if p := points("port1"); len(p) != 0 {
		t.Errorf("a disabled port has points: %+v", p)
	}
	var set struct {
		Outdated int `json:"outdated_agents"`
	}
	g.ok("GET", "/api/settings", "", "", nil, &set)
	if set.Outdated != 0 {
		t.Errorf("%d outdated agents", set.Outdated)
	}
	g.ok("DELETE", "/api/endpoints/"+id, "", "", nil, nil)
	if p := points("port7"); len(p) != 0 {
		t.Error("history outlived the endpoint")
	}
}

func TestDeviceOfflineAlerts(t *testing.T) {
	c := newOfflineClock(t)
	st := c.n.st
	relay, router := enroll(t, st, "relay"), enroll(t, st, "router")
	if _, err := st.db.Exec(`UPDATE endpoints SET connection_id='c1' WHERE id=?`, router); err != nil {
		t.Fatal(err)
	}
	if err := st.saveConnection(&connection{Connection: proto.Connection{ID: "c1", Type: proto.ConnRouterOS}, RelayID: relay, Name: "router"}); err != nil {
		t.Fatal(err)
	}
	want(t, c.run(6*time.Minute, relay, router))
	// The router fails while its relay goes on.
	want(t, c.run(4*time.Minute, relay))
	got := c.run(2*time.Minute, relay)
	want(t, got, "Endpoint offline")
	if got[0].Message != "router" {
		t.Errorf("message = %q", got[0].Message)
	}
	want(t, c.run(time.Minute, relay, router), "Endpoint back online")
	// The relay fails: one message, which mentions what that hides.
	got = c.run(20 * time.Minute)
	want(t, got, "Endpoint offline")
	if got[0].Message != "relay (and the monitoring of 1 device(s) through it)" {
		t.Errorf("message = %q", got[0].Message)
	}
	// It is back before it reached the router again: nobody knows for how long
	// the router was gone, so the time starts now.
	want(t, c.run(4*time.Minute, relay), "Endpoint back online")
	want(t, c.run(2*time.Minute, relay), "Endpoint offline")
	want(t, c.run(time.Minute, relay, router), "Endpoint back online")
}

func TestPatchRolloutWithRouter(t *testing.T) {
	f, ids := newFleet(t, "a", "gw")
	gw := ids[1]
	info := routerInfo
	info.Hostname = "gw"
	f.exec(`UPDATE endpoints SET connection_id='c1' WHERE id=?`, gw)
	check := func(up int64) {
		if err := f.s.st.Checkin(gw, proto.CheckinRequest{Info: info, Metrics: proto.Metrics{TS: now(), Uptime: uint64(up)}}); err != nil {
			t.Fatal(err)
		}
	}
	check(5000)
	f.exec(`UPDATE endpoints SET tags='["canary"]' WHERE id=?`, gw)
	a, _, err := f.s.startAction(createActionReq{Kind: proto.JobPatch, EndpointIDs: ids, Params: json.RawMessage(`{"mode":"all","reboot":"if_required","rollout":{"batch_size":1,"canary_tag":"canary"}}`)}, "x")
	if err != nil {
		t.Fatal(err)
	}
	f.act = a
	f.want("start", ids, "pending queued")
	// The relay reports once the router is back.
	f.install(gw, proto.JobResult{Status: proto.StatusSucceeded, Result: json.RawMessage(`{"rebooted":true}`)}, 5)
	f.tick()
	f.want("not seen since", ids, "pending succeeded")
	check(60)
	f.tick()
	f.want("back", ids, "queued succeeded")
}
