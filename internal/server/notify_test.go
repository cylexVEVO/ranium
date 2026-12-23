package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ranium/internal/proto"
)

const testSecret = "br_usr_a1b2c3d4e5f6"

func newTestNotifier(t *testing.T) *notifier {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	setNotify(t, st, notifySettings{Secret: testSecret})
	return newNotifier(st, "https://ranium.example/", 95*time.Second)
}

func setNotify(t *testing.T, st *Store, c notifySettings) {
	t.Helper()
	if err := st.SetSetting(notifySettingKey, mustJSON(c)); err != nil {
		t.Fatal(err)
	}
}

// step runs a check and returns the messages it queued.
func step(t *testing.T, n *notifier, at time.Time) []brrrMessage {
	t.Helper()
	if err := n.check(at); err != nil {
		t.Fatal(err)
	}
	var out []brrrMessage
	for len(n.queue) > 0 {
		out = append(out, <-n.queue)
	}
	return out
}

func want(t *testing.T, got []brrrMessage, titles ...string) {
	t.Helper()
	var have []string
	for _, m := range got {
		have = append(have, m.Title)
	}
	if strings.Join(have, "|") != strings.Join(titles, "|") {
		t.Fatalf("messages = %+v, want titles %q", got, titles)
	}
}

func enroll(t *testing.T, st *Store, host string) string {
	t.Helper()
	id, _, err := st.Enroll("machine-"+host, host)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func seen(t *testing.T, st *Store, id string, at time.Time) {
	t.Helper()
	if _, err := st.db.Exec(`UPDATE endpoints SET last_seen=? WHERE id=?`, at.Unix(), id); err != nil {
		t.Fatal(err)
	}
}

func TestNotifyOffline(t *testing.T) {
	n := newTestNotifier(t)
	t0 := time.Now()
	a, b, dead := enroll(t, n.st, "a"), enroll(t, n.st, "b"), enroll(t, n.st, "dead")
	seen(t, n.st, dead, t0.Add(-24*time.Hour))

	// tick advances in steps the monitor doesn't take for downtime.
	at := t0
	tick := func(d time.Duration, online ...string) (out []brrrMessage) {
		for end := at.Add(d); at.Before(end); {
			at = at.Add(30 * time.Second)
			for _, id := range online {
				seen(t, n.st, id, at)
			}
			out = append(out, step(t, n, at)...)
		}
		return out
	}

	want(t, step(t, n, at))
	want(t, tick(6*time.Minute, a, b)) // long offline before the first check: silent
	want(t, tick(4*time.Minute, a))
	got := tick(2*time.Minute, a)
	want(t, got, "Endpoint offline")
	if got[0].Message != "b" || got[0].OpenURL != "https://ranium.example/#/endpoints/"+b {
		t.Fatalf("message = %+v", got[0])
	}
	want(t, tick(5*time.Minute, a))
	want(t, tick(time.Minute, a, b), "Endpoint back online")

	// Both go away at once: one message.
	got = tick(6 * time.Minute)
	want(t, got, "2 endpoints offline")
	want(t, tick(time.Minute, a, b), "2 endpoints back online")

	// Server downtime isn't the endpoints' fault.
	at = at.Add(2 * time.Hour)
	want(t, step(t, n, at))
	want(t, tick(10*time.Minute, a, b))
}

func TestNotifyDiskAndSecurity(t *testing.T) {
	n := newTestNotifier(t)
	at := time.Now()
	id := enroll(t, n.st, "web")
	report := func(root, data float64, security int) []brrrMessage {
		t.Helper()
		err := n.st.Checkin(id, proto.CheckinRequest{Info: proto.SystemInfo{Hostname: "web"},
			Metrics: proto.Metrics{Disks: []proto.DiskUsage{{Mount: "/", Percent: root}, {Mount: "/data", Percent: data}}}})
		if err != nil {
			t.Fatal(err)
		}
		ups := make([]proto.Update, security)
		for i := range ups {
			ups[i].Security = true
		}
		if err := n.st.SaveInventory(id, proto.InventoryReport{Updates: ups}); err != nil {
			t.Fatal(err)
		}
		return step(t, n, at)
	}
	report(95, 50, 2)
	n.quietUntil = time.Time{}
	want(t, report(95, 50, 2)) // baseline
	got := report(95, 91, 5)
	want(t, got, "New security updates", "Disk almost full")
	if got[0].Message != "web: 5 waiting (3 new)" || got[1].Message != "web: /data is 91% full" {
		t.Fatalf("messages = %+v", got)
	}
	want(t, report(95, 88, 0))
	want(t, report(95, 91, 0)) // not re-armed at 88%
	want(t, report(95, 80, 0))
	want(t, report(95, 91, 1), "New security updates", "Disk almost full")

	setNotify(t, n.st, notifySettings{Secret: testSecret, Events: map[string]bool{eventSecurity: false}})
	want(t, report(95, 91, 9))
	setNotify(t, n.st, notifySettings{Secret: testSecret})
	want(t, report(95, 91, 9)) // nothing left over from while it was off
}

func TestNotifyLoad(t *testing.T) {
	n := newTestNotifier(t)
	id := enroll(t, n.st, "web")
	at := time.Now()
	run := func(d time.Duration, cpu, mem float64) (out []brrrMessage) {
		t.Helper()
		for end := at.Add(d); at.Before(end); {
			at = at.Add(30 * time.Second)
			seen(t, n.st, id, at)
			if _, err := n.st.db.Exec(`INSERT INTO metrics(endpoint_id,ts,cpu,mem,disk,load1,rx,tx) VALUES(?,?,?,?,0,0,0,0)`, id, at.Unix(), cpu, mem); err != nil {
				t.Fatal(err)
			}
			out = append(out, step(t, n, at)...)
		}
		return out
	}
	want(t, run(20*time.Minute, 10, 95)) // memory was high from the start: silent
	want(t, run(3*time.Minute, 100, 95)) // a spike
	want(t, run(15*time.Minute, 10, 95))
	got := run(15*time.Minute, 100, 95)
	want(t, got, "High CPU usage")
	if !strings.HasPrefix(got[0].Message, "web: 9") || !strings.HasSuffix(got[0].Message, "% CPU over 10 minutes") {
		t.Fatalf("message = %q", got[0].Message)
	}
	want(t, run(15*time.Minute, 85, 50)) // CPU not re-armed at 85%, memory is
	want(t, run(15*time.Minute, 95, 95), "High memory usage")
	want(t, run(15*time.Minute, 20, 20))

	// Back after a gap: too few samples to tell until the window has filled.
	at = at.Add(time.Hour)
	want(t, run(8*time.Minute, 100, 20))
	want(t, run(3*time.Minute, 100, 20), "High CPU usage")
}

func TestNotifyActions(t *testing.T) {
	n := newTestNotifier(t)
	at := time.Now()
	a, b, c := enroll(t, n.st, "a"), enroll(t, n.st, "b"), enroll(t, n.st, "c")
	create := func(kind, params string, eps ...string) int64 {
		t.Helper()
		act := &Action{Kind: kind, Name: "Job", Params: json.RawMessage(params), ExpiresAt: now() + 3600}
		var jobs []JobSpec
		for _, ep := range eps {
			jobs = append(jobs, JobSpec{EndpointID: ep, Params: struct{}{}})
		}
		if err := n.st.CreateAction(act, jobs); err != nil {
			t.Fatal(err)
		}
		return act.ID
	}

	create(proto.JobPatch, `{}`, a, b, c)
	want(t, step(t, n, at))
	finish(t, n.st, a, proto.StatusFailed)
	got := step(t, n, at)
	want(t, got, "Action failing")
	if got[0].Message != "Job: 1 failed, 2 still to finish.\nFailed on: a" {
		t.Fatalf("message = %q", got[0].Message)
	}
	want(t, step(t, n, at))
	finish(t, n.st, b, proto.StatusFailed)
	want(t, step(t, n, at))
	finish(t, n.st, c, proto.StatusSucceeded)
	got = step(t, n, at)
	want(t, got, "Action finished with failures")
	if got[0].Message != "Job: 1 succeeded, 2 failed.\nFailed on: a, b" {
		t.Fatalf("message = %q", got[0].Message)
	}
	want(t, step(t, n, at))

	// Success is reported only on request; questions and cancellations never.
	create(proto.JobScan, `{}`, a)
	finish(t, n.st, a, proto.StatusSucceeded)
	want(t, step(t, n, at))
	setNotify(t, n.st, notifySettings{Secret: testSecret, Events: map[string]bool{eventActionDone: true}})
	create(proto.JobScan, `{}`, a)
	finish(t, n.st, a, proto.StatusSucceeded)
	want(t, step(t, n, at), "Action finished")
	create(proto.JobSensor, `{}`, a)
	finish(t, n.st, a, proto.StatusFailed)
	if _, err := n.st.CancelAction(create(proto.JobScan, `{}`, a)); err != nil {
		t.Fatal(err)
	}
	want(t, step(t, n, at))

	// A rollout isn't finished until the new build is verified.
	d := enroll(t, n.st, "d") // not patched just now, which would hold the update back
	id := create(proto.JobUpdateAgent, `{"rollout":{"batch_size":1,"max_failures":1}}`, d)
	finish(t, n.st, d, proto.StatusSucceeded)
	want(t, step(t, n, at))
	if _, err := n.st.db.Exec(`UPDATE jobs SET result='{"verified":true}' WHERE action_id=?`, id); err != nil {
		t.Fatal(err)
	}
	want(t, step(t, n, at), "Action finished")
}

func TestNotifyDelivery(t *testing.T) {
	n := newTestNotifier(t)
	n.backoff = []time.Duration{time.Millisecond, time.Millisecond}
	var codes []int
	var bodies []brrrMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/"+testSecret || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request = %s %s %s", r.Method, r.URL, r.Header.Get("Content-Type"))
		}
		var m brrrMessage
		_ = json.NewDecoder(r.Body).Decode(&m)
		bodies = append(bodies, m)
		code := 200
		if len(codes) > 0 {
			code, codes = codes[0], codes[1:]
		}
		w.WriteHeader(code)
	}))
	n.api = srv.URL + "/v1/"
	for _, tc := range []struct {
		codes []int
		calls int
		ok    bool
	}{
		{nil, 1, true},
		{[]int{503, 429}, 3, true},
		{[]int{500, 500, 500}, 3, false},
		{[]int{404}, 1, false},
		{[]int{302}, 1, false},
	} {
		codes, bodies = tc.codes, nil
		n.deliverOne(context.Background(), brrrMessage{Title: "t", Message: "m"})
		_, lastErr := n.status()
		if len(bodies) != tc.calls || (lastErr == "") != tc.ok || bodies[0].Message != "m" {
			t.Errorf("%v: %d calls, error %q", tc, len(bodies), lastErr)
		}
	}
	srv.Close()
	if err := n.send(context.Background(), testSecret, brrrMessage{}); err == nil || strings.Contains(err.Error(), testSecret) {
		t.Errorf("unreachable: %v", err)
	}
}

func TestNotifySettingsAPI(t *testing.T) {
	st := newTestNotifier(t).st
	setNotify(t, st, notifySettings{})
	s, err := New(st, Options{AdminPassword: "password"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.CreateSession("admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		r.Header.Set("X-Ranium", "1")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), testSecret) {
			t.Errorf("%s %s reveals the secret", method, path)
		}
		return w.Code, w.Body.String()
	}
	const p = "/api/settings/notifications"
	for _, bad := range []string{`{"offline_minutes":5}`, `{"webhook":"https://evil.example/v1/abcdefgh","offline_minutes":5}`,
		`{"webhook":"https://api.brrr.now/v1/../../abcdefgh","offline_minutes":5}`, `{"webhook":"` + testSecret + `","offline_minutes":0}`} {
		if code, _ := call("PUT", p, bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, body := call("PUT", p, `{"webhook":" https://api.brrr.now/v1/`+testSecret+` ","offline_minutes":7,"events":{"disk_full":false}}`); code != 200 {
		t.Fatalf("connect: %d %s", code, body)
	}
	if code, _ := call("PUT", p, `{"offline_minutes":8}`); code != 200 { // keeps the webhook and events
		t.Fatal(code)
	}
	c, _ := st.notifySettings()
	if c.Secret != testSecret || c.OfflineMinutes != 8 || c.enabled(eventDisk) || !c.enabled(eventOffline) {
		t.Fatalf("settings = %+v", c)
	}
	if code, body := call("GET", "/api/settings", ""); code != 200 || !strings.Contains(body, `"webhook_hint":"e5f6"`) {
		t.Fatalf("settings: %d %s", code, body)
	}
	if code, _ := call("DELETE", p, ""); code != 200 {
		t.Fatal(code)
	}
	if c, _ = st.notifySettings(); c.Secret != "" || c.OfflineMinutes != 8 {
		t.Fatalf("after disconnect: %+v", c)
	}
}
