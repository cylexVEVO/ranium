package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ranium/internal/proto"
)

func TestScheduleNext(t *testing.T) {
	const layout = "2006-01-02 15:04"
	ny := "America/New_York"
	for _, c := range []struct {
		name, tz, from, want string
		spec                 ScheduleSpec
	}{
		{"later today", "UTC", "2026-12-23 01:00", "2026-12-23 02:00", ScheduleSpec{Freq: freqWeekly, Days: []int{0, 1, 2, 3, 4, 5, 6}, Time: "02:00"}},
		{"strictly after", "UTC", "2026-12-23 02:00", "2026-12-24 02:00", ScheduleSpec{Freq: freqWeekly, Days: []int{0, 1, 2, 3, 4, 5, 6}, Time: "02:00"}},
		{"next listed day", "UTC", "2026-12-23 03:00", "2026-12-26 02:00", ScheduleSpec{Freq: freqWeekly, Days: []int{3, 6}, Time: "02:00"}},
		{"second Tuesday", "UTC", "2026-12-09 00:00", "2027-01-12 02:00", ScheduleSpec{Freq: freqMonthly, Week: 2, Days: []int{2}, Time: "02:00"}},
		{"last Sunday, five of them", "UTC", "2027-01-20 00:00", "2027-01-31 02:00", ScheduleSpec{Freq: freqMonthly, Week: weekLast, Days: []int{0}, Time: "02:00"}},
		{"last Sunday, four of them", "UTC", "2027-02-01 00:00", "2027-02-28 02:00", ScheduleSpec{Freq: freqMonthly, Week: weekLast, Days: []int{0}, Time: "02:00"}},
		{"keeps local time across DST", ny, "2027-03-13 12:00", "2027-03-15 04:00", ScheduleSpec{Freq: freqWeekly, Days: []int{1}, Time: "04:00"}},
	} {
		loc, _ := time.LoadLocation(c.tz)
		from, _ := time.ParseInLocation(layout, c.from, loc)
		c.spec.TZ = c.tz
		if got := time.Unix(c.spec.next(from), 0).In(loc).Format(layout); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	once := ScheduleSpec{Freq: freqOnce, At: 1000}
	if once.next(time.Unix(999, 0)) != 1000 || once.next(time.Unix(1000, 0)) != 0 {
		t.Error("once: wrong next run")
	}
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s, err := New(st, Options{AgentsDir: t.TempDir(), AdminPassword: "password"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addEndpoint(t *testing.T, s *Server, name string, updates ...proto.Update) string {
	t.Helper()
	id, _, err := s.st.Enroll("machine-"+name, name)
	if err != nil {
		t.Fatal(err)
	}
	checkin(t, s.st, id, "old")
	if err := s.st.SaveInventory(id, proto.InventoryReport{Updates: updates, ScannedAt: now()}); err != nil {
		t.Fatal(err)
	}
	return id
}

func addSchedule(t *testing.T, s *Server, sp ScheduleSpec, nextRun int64) *Schedule {
	t.Helper()
	if err := sp.validate(); err != nil {
		t.Fatal(err)
	}
	sc := &Schedule{ScheduleSpec: sp, Enabled: true, NextRun: nextRun}
	if err := s.st.SaveSchedule(sc); err != nil {
		t.Fatal(err)
	}
	return sc
}

func reload(t *testing.T, s *Server, sc *Schedule) *Schedule {
	t.Helper()
	got, err := s.st.Schedule(sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func actionCount(t *testing.T, s *Server) int {
	t.Helper()
	l, err := s.st.Actions(100, "")
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

func TestScheduledPatch(t *testing.T) {
	s := newTestServer(t)
	security := proto.Update{ID: "openssl", Name: "openssl", Security: true}
	a := addEndpoint(t, s, "a", security)
	b := addEndpoint(t, s, "b", proto.Update{ID: "vim", Name: "vim"})

	due := now() - 60
	sc := addSchedule(t, s, ScheduleSpec{
		Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"security"}`), WindowMinutes: 60,
		Freq: freqWeekly, Days: []int{0, 1, 2, 3, 4, 5, 6}, Time: "02:00", TZ: "UTC",
	}, due)
	// Applicability is resolved when the schedule fires, not when it is saved.
	c := addEndpoint(t, s, "c", security)

	// Nobody has been scanned for this run yet, so that comes first. b's scan
	// turns up a security update its previous one didn't have.
	tick := func() {
		t.Helper()
		if err := s.startDueSchedules(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	tick()
	tick()
	if got := reload(t, s, sc); got.LastRun != 0 || actionCount(t, s) != 1 {
		t.Fatalf("did not wait for the scan: %+v", got)
	}
	finish(t, s.st, a, proto.StatusSucceeded)
	finish(t, s.st, c, proto.StatusFailed)
	if err := s.st.SaveInventory(b, proto.InventoryReport{Updates: []proto.Update{security}, ScannedAt: now()}); err != nil {
		t.Fatal(err)
	}
	finish(t, s.st, b, proto.StatusSucceeded)
	tick()
	got := reload(t, s, sc)
	if got.LastActionID == 0 || got.LastResult != "" || !got.Enabled || got.NextRun <= now() {
		t.Fatalf("after run: %+v", got)
	}
	jobs := jobStatuses(t, s.st, got.LastActionID)
	if len(jobs) != 3 || jobs[a] != "queued" || jobs[b] != "queued" || jobs[c] != "queued" {
		t.Fatalf("jobs = %v", jobs)
	}
	act, _ := s.st.Action(got.LastActionID)
	if act.ExpiresAt != due+3600 {
		t.Errorf("expires %d, want the end of the window %d", act.ExpiresAt, due+3600)
	}
	if err := s.startDueSchedules(time.Now()); err != nil || actionCount(t, s) != 2 {
		t.Fatalf("ran twice (err %v)", err)
	}

	// The next run leaves out endpoints that are still busy with this one.
	got.NextRun = now()
	_ = s.st.SaveSchedule(got)
	tick()
	if _, err := s.st.db.Exec(`UPDATE jobs SET status='succeeded' WHERE action_id=(SELECT max(id) FROM actions)`); err != nil {
		t.Fatal(err)
	}
	tick()
	if got = reload(t, s, sc); actionCount(t, s) != 3 || !strings.Contains(got.LastResult, "in progress") {
		t.Fatalf("overlapping run: %+v", got)
	}
}

func TestScheduleScansAhead(t *testing.T) {
	s := newTestServer(t)
	on := addEndpoint(t, s, "on", proto.Update{ID: "vim", Name: "vim"})
	off := addEndpoint(t, s, "off", proto.Update{ID: "vim", Name: "vim"})
	if _, err := s.st.db.Exec(`UPDATE endpoints SET last_seen=0 WHERE id=?`, off); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(time.Hour)
	sc := addSchedule(t, s, ScheduleSpec{
		Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all"}`), WindowMinutes: 60,
		EndpointIDs: []string{on, off}, Freq: freqOnce, At: at.Unix(),
	}, at.Unix())
	step := func(d time.Duration, wantActions int) {
		t.Helper()
		if err := s.startDueSchedules(at.Add(d)); err != nil {
			t.Fatal(err)
		}
		if n := actionCount(t, s); n != wantActions {
			t.Fatalf("at %v: %d actions, want %d", d, n, wantActions)
		}
	}
	step(-scanLead-time.Second, 0)
	step(-scanLead, 1)
	l, _ := s.st.Actions(1, proto.JobScan)
	if jobs := jobStatuses(t, s.st, l[0].ID); len(jobs) != 1 || jobs[on] != "queued" {
		t.Fatalf("scan jobs = %v, want only the online endpoint", jobs)
	}
	step(-time.Second, 1) // never early, even though the scan's time is up
	step(0, 2)            // and an unanswered scan doesn't hold up the run
	if jobs := jobStatuses(t, s.st, reload(t, s, sc).LastActionID); len(jobs) != 2 {
		t.Fatalf("patch jobs = %v", jobs)
	}
}

func TestScheduleMissedWindow(t *testing.T) {
	s := newTestServer(t)
	addEndpoint(t, s, "a", proto.Update{ID: "vim", Name: "vim"})
	sc := addSchedule(t, s, ScheduleSpec{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all"}`), WindowMinutes: 60, Freq: freqOnce, At: now() - 3601}, now()-3601)
	_ = s.startDueSchedules(time.Now())
	got := reload(t, s, sc)
	if actionCount(t, s) != 0 || !strings.HasPrefix(got.LastResult, "Missed") || got.Enabled || got.NextRun != 0 {
		t.Fatalf("missed run: %+v", got)
	}
}

func TestScheduledAgentUpdateUsesCurrentBuild(t *testing.T) {
	s := newTestServer(t)
	ids := []string{addEndpoint(t, s, "a"), addEndpoint(t, s, "b"), addEndpoint(t, s, "c")}
	sc := addSchedule(t, s, ScheduleSpec{
		Kind: proto.JobUpdateAgent, Params: json.RawMessage(`{"rollout":{"batch_size":1,"max_failures":1}}`),
		EndpointIDs: ids[:2], Freq: freqOnce, At: now(),
	}, now())
	bin := filepath.Join(s.opt.AgentsDir, "ranium-agent-linux-amd64")
	if err := os.WriteFile(bin, []byte("new build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.startDueSchedules(time.Now()); err != nil {
		t.Fatal(err)
	}
	got := reload(t, s, sc)
	jobs := jobStatuses(t, s.st, got.LastActionID)
	first, second := ids[0], ids[1]
	if jobs[first] != "queued" {
		first, second = second, first
	}
	if len(jobs) != 2 || jobs[first] != "queued" || jobs[second] != "pending" {
		t.Fatalf("jobs = %v (%s)", jobs, got.LastResult)
	}
	if got.Enabled {
		t.Error("a one-off schedule must turn itself off")
	}
	d, _ := s.st.DispatchJobs(context.Background(), first)
	if want, _ := hashFile(bin); len(d) != 1 || !strings.Contains(string(d[0].Params), want) {
		t.Fatalf("dispatched %v", d)
	}
}

// A patch and an agent update due together must run one after the other.
func TestPatchAndAgentUpdateDoNotOverlap(t *testing.T) {
	s := newTestServer(t)
	ep := addEndpoint(t, s, "a")
	for _, kind := range []string{proto.JobUpdateAgent, proto.JobPatch, proto.JobScan} {
		if err := s.st.CreateAction(&Action{Kind: kind, Params: json.RawMessage(`{}`), ExpiresAt: now() + 3600}, []JobSpec{{EndpointID: ep}}); err != nil {
			t.Fatal(err)
		}
	}
	types := func() string {
		jobs, err := s.st.DispatchJobs(context.Background(), ep)
		if err != nil {
			t.Fatal(err)
		}
		var l []string
		for _, j := range jobs {
			l = append(l, j.Type)
		}
		return strings.Join(l, ",")
	}
	if got := types(); got != "update_agent,scan" {
		t.Fatalf("first dispatch: %s", got)
	}
	if got := types(); got != "" {
		t.Fatalf("dispatched %s during the agent update", got)
	}
	if _, err := s.st.db.Exec(`UPDATE jobs SET status='succeeded', finished_at=? WHERE status='running'`, now()); err != nil {
		t.Fatal(err)
	}
	if got := types(); got != "" {
		t.Fatalf("dispatched %s while the agent may be restarting", got)
	}
	_, _ = s.st.db.Exec(`UPDATE jobs SET finished_at=? WHERE status='succeeded'`, now()-restartGrace-1)
	if got := types(); got != "patch" {
		t.Fatalf("after the restart: %q", got)
	}
}

func TestScheduleAPI(t *testing.T) {
	s := newTestServer(t)
	tok, _ := s.st.CreateSession("admin", time.Hour)
	call := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		r.Header.Set("X-Ranium", "1")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	const ok = `"kind":"patch","params":{"mode":"all"},"freq":"weekly","days":[1],"time":"02:00","tz":"Europe/Berlin"`
	for _, bad := range []string{
		`{"kind":"reboot","freq":"once","at":99999999999}`,
		`{"kind":"patch","params":{"mode":"nope"},"freq":"once","at":99999999999}`,
		`{"kind":"update_agent","freq":"once","at":1}`,
		`{` + strings.Replace(ok, "[1]", "[]", 1) + `}`,
		`{` + strings.Replace(ok, "[1]", "[7]", 1) + `}`,
		`{` + strings.Replace(ok, "02:00", "25:00", 1) + `}`,
		`{` + strings.Replace(ok, "Europe/Berlin", "Mars/Base", 1) + `}`,
		`{` + strings.Replace(ok, "weekly", "monthly", 1) + `}`,
	} {
		if code, out := call("POST", "/api/schedules", bad); code != 400 {
			t.Errorf("%s: %d %s", bad, code, out)
		}
	}
	code, out := call("POST", "/api/schedules", `{`+ok+`}`)
	var sc Schedule
	if _ = json.Unmarshal([]byte(out), &sc); code != 200 || sc.NextRun == 0 || !sc.Enabled || sc.Name != "All updates" {
		t.Fatalf("create: %d %s", code, out)
	}
	if code, out = call("PUT", "/api/schedules/1", `{`+ok+`,"enabled":false}`); code != 200 || !strings.Contains(out, `"next_run":0`) {
		t.Fatalf("disable: %d %s", code, out)
	}
	if code, _ = call("PUT", "/api/schedules/99", `{`+ok+`}`); code != 404 {
		t.Errorf("unknown id: %d", code)
	}
	if code, out = call("DELETE", "/api/schedules/1", ""); code != 200 {
		t.Fatalf("delete: %d %s", code, out)
	}
	if _, out = call("GET", "/api/schedules", ""); strings.TrimSpace(out) != "[]" {
		t.Errorf("list after delete: %s", out)
	}
}
