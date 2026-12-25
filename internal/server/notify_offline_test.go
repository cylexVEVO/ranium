package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ranium/internal/proto"
)

// offlineClock runs the monitor over simulated time.
type offlineClock struct {
	t  *testing.T
	n  *notifier
	at time.Time
}

func newOfflineClock(t *testing.T) *offlineClock {
	return &offlineClock{t, newTestNotifier(t), time.Now()}
}

// run advances in steps the monitor doesn't take for downtime.
func (c *offlineClock) run(d time.Duration, online ...string) (out []brrrMessage) {
	c.t.Helper()
	for end := c.at.Add(d); c.at.Before(end); {
		c.at = c.at.Add(15 * time.Second)
		for _, id := range online {
			seen(c.t, c.n.st, id, c.at)
		}
		out = append(out, step(c.t, c.n, c.at)...)
	}
	return out
}

func (c *offlineClock) alerts(on bool, ids ...string) {
	c.t.Helper()
	if err := c.n.st.SetNotifyOffline(ids, on, c.at); err != nil {
		c.t.Fatal(err)
	}
}

func TestOfflineAlertsPerEndpoint(t *testing.T) {
	c := newOfflineClock(t)
	st := c.n.st
	a, b, laptop := enroll(t, st, "a"), enroll(t, st, "b"), enroll(t, st, "laptop")
	eps, err := st.Endpoints(0, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if !e.NotifyOffline {
			t.Errorf("%s: offline alerts are off by default", e.Hostname)
		}
	}
	c.alerts(false, laptop)
	if enroll(t, st, "laptop") != laptop {
		t.Fatal("re-enrolling made a new endpoint")
	}
	if e, err := st.Endpoint(laptop, 0); err != nil || e.NotifyOffline {
		t.Fatalf("re-enrolling reset the setting: %+v, %v", e, err)
	}

	want(t, c.run(6*time.Minute, a, b, laptop))
	want(t, c.run(10*time.Minute, a, b)) // only the laptop: silent
	if e, _ := st.Endpoint(laptop, c.at.Add(-c.n.onlineAfter).Unix()); e.Online {
		t.Error("the laptop doesn't show as offline")
	}
	want(t, c.run(5*time.Minute, a, b, laptop))

	// Combined messages leave it out.
	got := c.run(6 * time.Minute)
	want(t, got, "2 endpoints offline")
	if got[0].Message != "a, b" {
		t.Errorf("message = %q", got[0].Message)
	}
	got = c.run(time.Minute, a, b, laptop)
	want(t, got, "2 endpoints back online")
	if got[0].Message != "a, b" {
		t.Errorf("message = %q", got[0].Message)
	}
	got = c.run(6*time.Minute, b)
	want(t, got, "Endpoint offline")
	if got[0].Message != "a" || !strings.HasSuffix(got[0].OpenURL, "/endpoints/"+a) {
		t.Errorf("message = %+v", got[0])
	}
}

func TestOfflineAlertsOffKeepsOthers(t *testing.T) {
	c := newOfflineClock(t)
	st := c.n.st
	id := enroll(t, st, "laptop")
	c.alerts(false, id)
	sample := func(d time.Duration, load float64) (out []brrrMessage) {
		t.Helper()
		for end := c.at.Add(d); c.at.Before(end); {
			if _, err := st.db.Exec(`INSERT INTO metrics(endpoint_id,ts,cpu,mem,disk,load1,rx,tx) VALUES(?,?,?,?,0,0,0,0)`, id, c.at.Unix(), load, load); err != nil {
				t.Fatal(err)
			}
			out = append(out, c.run(15*time.Second, id)...)
		}
		return out
	}
	want(t, sample(12*time.Minute, 10))
	want(t, sample(12*time.Minute, 100), "High CPU usage", "High memory usage")

	if err := st.Checkin(id, proto.CheckinRequest{Info: proto.SystemInfo{Hostname: "laptop"},
		Metrics: proto.Metrics{Disks: []proto.DiskUsage{{Mount: "/", Percent: 95}}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveInventory(id, proto.InventoryReport{Updates: []proto.Update{{Security: true}}}); err != nil {
		t.Fatal(err)
	}
	act := &Action{Kind: proto.JobScan, Name: "Scan", Params: json.RawMessage(`{}`), ExpiresAt: now() + 3600}
	if err := st.CreateAction(act, []JobSpec{{EndpointID: id, Params: struct{}{}}}); err != nil {
		t.Fatal(err)
	}
	finish(t, st, id, proto.StatusFailed)
	want(t, c.run(15*time.Second, id), "New security updates", "Disk almost full", "Action finished with failures")
}

func TestOfflineAlertsChangedDuringOutage(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(c *offlineClock, id string)
	}{
		{"off after the alert", func(c *offlineClock, id string) {
			want(t, c.run(6*time.Minute), "Endpoint offline")
			c.alerts(false, id)
			want(t, c.run(5*time.Minute))
			want(t, c.run(time.Minute, id))
			c.alerts(true, id)
		}},
		{"off after the alert, on before it is back", func(c *offlineClock, id string) {
			want(t, c.run(6*time.Minute), "Endpoint offline")
			c.alerts(false, id)
			want(t, c.run(time.Minute))
			c.alerts(true, id)
			want(t, c.run(time.Minute))
		}},
		{"on during a silent outage", func(c *offlineClock, id string) {
			c.alerts(false, id)
			want(t, c.run(10*time.Minute))
			c.alerts(true, id)
			want(t, c.run(10*time.Minute))
		}},
		{"on after it went offline, before the offline time", func(c *offlineClock, id string) {
			c.alerts(false, id)
			want(t, c.run(3*time.Minute))
			c.alerts(true, id)
			want(t, c.run(10*time.Minute))
		}},
		{"off and on between two checks", func(c *offlineClock, id string) {
			want(t, c.run(3*time.Minute))
			c.alerts(false, id)
			c.alerts(true, id)
			want(t, c.run(10*time.Minute))
		}},
		{"off while the server restarts", func(c *offlineClock, id string) {
			c.alerts(false, id)
			want(t, c.run(10*time.Minute))
			c.at = c.at.Add(time.Hour)
			want(t, c.run(time.Minute))
			c.alerts(true, id)
			want(t, c.run(10*time.Minute))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newOfflineClock(t)
			id := enroll(t, c.n.st, "laptop")
			want(t, c.run(6*time.Minute, id))
			tc.run(c, id)
			want(t, c.run(2*time.Minute, id)) // back: nothing to say
			// From here on it alerts as usual.
			want(t, c.run(6*time.Minute), "Endpoint offline")
			want(t, c.run(time.Minute, id), "Endpoint back online")
		})
	}

	// Turned on while it is online: the next outage counts, even if the last
	// check-in was before the change.
	c := newOfflineClock(t)
	id := enroll(t, c.n.st, "laptop")
	c.alerts(false, id)
	want(t, c.run(6*time.Minute, id))
	c.at = c.at.Add(20 * time.Second)
	c.alerts(true, id)
	want(t, c.run(6*time.Minute), "Endpoint offline")

	// Saving the same value again changes nothing.
	c.alerts(true, id)
	want(t, c.run(time.Minute, id), "Endpoint back online")
}

// A message waiting for its retry is brought up to date.
func TestOfflineAlertsChangedBeforeRetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(c *offlineClock, a, b string)
		title  string // of the retry; empty: none
		text   string
	}{
		{"nothing", func(*offlineClock, string, string) {}, "2 endpoints offline", "a, b"},
		{"one off", func(c *offlineClock, a, b string) { c.alerts(false, a) }, "Endpoint offline", "b"},
		{"both off", func(c *offlineClock, a, b string) { c.alerts(false, a, b) }, "", ""},
		{"one off and on", func(c *offlineClock, a, b string) { c.alerts(false, a); c.alerts(true, a) }, "Endpoint offline", "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newOfflineClock(t)
			a, b := enroll(t, c.n.st, "a"), enroll(t, c.n.st, "b")
			want(t, c.run(6*time.Minute, a, b))
			got := c.run(6 * time.Minute)
			want(t, got, "2 endpoints offline")

			var sent []brrrMessage
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var m brrrMessage
				_ = json.NewDecoder(r.Body).Decode(&m)
				if sent = append(sent, m); len(sent) == 1 {
					tc.change(c, a, b)
					w.WriteHeader(503)
				}
			}))
			defer srv.Close()
			c.n.api, c.n.backoff = srv.URL+"/", []time.Duration{time.Millisecond}
			c.n.deliverOne(context.Background(), got[0])
			if tc.title == "" {
				want(t, sent, "2 endpoints offline")
				return
			}
			want(t, sent, "2 endpoints offline", tc.title)
			if sent[1].Message != tc.text || sent[1].OpenURL == "" || sent[1].ThreadID != "ranium-"+eventOffline {
				t.Errorf("retry = %+v", sent[1])
			}
		})
	}
}

func TestOfflineAlertsMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// schema has no added columns, as in a database from the first version.
	if _, err := db.Exec(schema + `INSERT INTO endpoints(id,machine_id,token_hash,hostname,tags,first_seen,last_seen) VALUES('e1','m1','x','old','["prod"]',1,1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 { // the second time the columns exist, and the setting must stay
		st, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		e, err := st.Endpoint("e1", 0)
		if err != nil || e.Hostname != "old" || !slices.Equal(e.Tags, []string{"prod"}) {
			t.Fatalf("endpoint = %+v, %v", e, err)
		}
		if muted, _ := st.offlineMuted(); e.NotifyOffline != (muted == 0) {
			t.Errorf("notify_offline = %v, %d muted", e.NotifyOffline, muted)
		}
		if e.NotifyOffline {
			err = st.SetNotifyOffline([]string{"e1"}, false, time.Now())
		} else {
			path = "" // seen off after reopening
		}
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
	}
	if path != "" {
		t.Error("the setting was lost when the database was reopened")
	}
}

func TestOfflineAlertsAPI(t *testing.T) {
	st := newTestNotifier(t).st
	s, err := New(st, Options{AdminPassword: "password"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.CreateSession("admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string, code int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		r.Header.Set("X-Ranium", "1")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != code {
			t.Errorf("%s %s %s: %d %s, want %d", method, path, body, w.Code, w.Body, code)
		}
		return w.Body.String()
	}
	a, b := enroll(t, st, "a"), enroll(t, st, "b")
	check := func(id string, on bool, tags ...string) {
		t.Helper()
		var e Endpoint
		if err := json.Unmarshal([]byte(call("GET", "/api/endpoints/"+id, "", 200)), &e); err != nil {
			t.Fatal(err)
		}
		if e.NotifyOffline != on || !slices.Equal(e.Tags, tags) {
			t.Errorf("%s: notify_offline %v, tags %v; want %v, %v", e.Hostname, e.NotifyOffline, e.Tags, on, tags)
		}
	}

	// Fields left out stay as they are.
	call("PATCH", "/api/endpoints/"+a, `{"tags":["web","prod"]}`, 200)
	check(a, true, "prod", "web")
	call("PATCH", "/api/endpoints/"+a, `{"notify_offline":false}`, 200)
	check(a, false, "prod", "web")
	call("PATCH", "/api/endpoints/"+a, `{"tags":["db"]}`, 200)
	check(a, false, "db")
	call("PATCH", "/api/endpoints/"+a, `{"tags":[],"notify_offline":true}`, 200)
	check(a, true)

	for _, bad := range []string{`{}`, ``, `{"notify_offline":"no"}`, `{"notify_offline":null}`, `{"tags":["not ok"],"notify_offline":false}`} {
		call("PATCH", "/api/endpoints/"+a, bad, 400)
	}
	check(a, true)
	call("PATCH", "/api/endpoints/nope", `{"notify_offline":false}`, 404)

	// Several at once: all or none.
	ids := `"endpoint_ids":["` + a + `","` + b + `"]`
	for _, bad := range []string{`{"notify_offline":false}`, `{"endpoint_ids":[],"notify_offline":false}`, `{` + ids + `}`, `{` + ids + `,"notify_offline":1}`} {
		call("PATCH", "/api/endpoints", bad, 400)
	}
	call("PATCH", "/api/endpoints", `{"endpoint_ids":["`+a+`","nope"],"notify_offline":false}`, 404)
	check(a, true)
	call("PATCH", "/api/endpoints/"+b, `{"tags":["keep"]}`, 200)
	call("PATCH", "/api/endpoints", `{`+ids+`,"notify_offline":false}`, 200)
	check(a, false)
	check(b, false, "keep")
	if body := call("GET", "/api/settings", "", 200); !strings.Contains(body, `"offline_muted":2`) {
		t.Errorf("settings don't count the endpoints: %s", body)
	}
	if body := call("GET", "/api/endpoints", "", 200); strings.Count(body, `"notify_offline":false`) != 2 {
		t.Errorf("list = %s", body)
	}
}
