package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranium/internal/proto"
)

// addManaged enrolls an endpoint using a package manager, with a current agent
// unless old is set.
func addManaged(t *testing.T, s *Server, name, manager string, old bool, updates ...proto.Update) string {
	t.Helper()
	id, _, err := s.st.Enroll("machine-"+name, name)
	if err != nil {
		t.Fatal(err)
	}
	info := proto.SystemInfo{Hostname: name, OS: "linux", Arch: "amd64", PkgManager: manager, PatchPolicy: proto.PatchPolicyVersion}
	if manager == "windows" {
		info.OS = "windows"
	}
	if old {
		info.PatchPolicy = 0
	}
	if err := s.st.Checkin(id, proto.CheckinRequest{Info: info}); err != nil {
		t.Fatal(err)
	}
	scan(t, s, id, updates...)
	return id
}

func scan(t *testing.T, s *Server, id string, updates ...proto.Update) {
	t.Helper()
	if err := s.st.SaveInventory(id, proto.InventoryReport{Updates: updates, ScannedAt: now()}); err != nil {
		t.Fatal(err)
	}
}

func addRule(t *testing.T, s *Server, spec RuleSpec) *PatchRule {
	t.Helper()
	if err := spec.validate(); err != nil {
		t.Fatal(err)
	}
	r := &PatchRule{RuleSpec: spec}
	if err := s.changePolicy(func() error { return s.st.SaveRule(r) }); err != nil {
		t.Fatal(err)
	}
	return r
}

// age moves the first-seen time of every known version back.
func age(t *testing.T, s *Server, days int64) {
	t.Helper()
	if _, err := s.st.db.Exec(`UPDATE update_seen SET first_seen=first_seen-?`, days*86400); err != nil {
		t.Fatal(err)
	}
}

func up(id, version string) proto.Update {
	return proto.Update{ID: id, Name: id, NewVersion: version}
}
func sec(id, version string) proto.Update { u := up(id, version); u.Security = true; return u }

func deploy(s *Server, mode string, packages ...string) (*Action, error) {
	a, _, err := s.startAction(createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(mustJSON(proto.PatchParams{Mode: mode, Packages: packages}))}, "test")
	return a, err
}

// jobParams returns the action's job params by hostname.
func jobParams(t *testing.T, s *Server, a *Action) map[string]proto.PatchParams {
	t.Helper()
	jobs, err := s.st.Jobs(a.ID, "", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]proto.PatchParams{}
	for _, j := range jobs {
		var p proto.PatchParams
		if err := json.Unmarshal(j.Params, &p); err != nil {
			t.Fatal(err)
		}
		out[j.Hostname] = p
	}
	return out
}

func kinds(t *testing.T, s *Server, id string) string {
	t.Helper()
	e, err := s.st.Endpoint(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := s.st.loadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	d := pol.decisions(e)
	var l []string
	for id, x := range d {
		l = append(l, id+"="+x.Kind)
	}
	slices.Sort(l)
	return strings.Join(l, " ")
}

func TestRuleValidate(t *testing.T) {
	for _, bad := range []RuleSpec{
		{}, {Kind: "nope", Pattern: "x"}, {Kind: ruleExclude}, {Kind: ruleExclude, Pattern: "a b"}, {Kind: ruleExclude, Pattern: "-oX"},
		{Kind: ruleExclude, Pattern: "x\nPin: y"}, {Kind: ruleHold, Pattern: "*"}, {Kind: ruleHold, Pattern: "*", Days: 366}, {Kind: ruleHold, Pattern: "*", Days: -1},
		{Kind: ruleExclude, Pattern: "x", OS: "linux", Tag: "db"}, {Kind: ruleExclude, Pattern: "x", OS: "beos"},
		{Kind: ruleExclude, Pattern: "x", Tag: "no spaces"}, {Kind: ruleExclude, Pattern: "x", Note: strings.Repeat("n", 501)},
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for in, want := range map[string]string{"kb5037771": "KB5037771", "5037771": "KB5037771", " postgresql* ": "postgresql*"} {
		r := RuleSpec{Kind: ruleExclude, Pattern: in, Days: 5, SecurityExempt: true}
		if err := r.validate(); err != nil || r.Pattern != want || r.Days != 0 || r.SecurityExempt {
			t.Errorf("%q: %+v %v", in, r, err)
		}
	}
}

func TestRuleScope(t *testing.T) {
	s := newTestServer(t)
	kb := proto.Update{ID: "guid", Name: "KB5037771, KB5037772", KB: "5037771,5037772", Title: "2024-05 Cumulative Update"}
	db := addManaged(t, s, "db", "apt", false, up("postgresql-16", "1"), up("vim", "1"))
	web := addManaged(t, s, "web", "dnf", false, up("postgresql-16", "1"))
	win := addManaged(t, s, "win", "windows", false, kb)
	if err := s.st.SetTags(db, []string{"db"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rule          RuleSpec
		db, web, wins string
	}{
		{RuleSpec{Pattern: "postgresql*"}, "postgresql-16=excluded", "postgresql-16=excluded", ""},
		{RuleSpec{Pattern: "postgresql*", Tag: "db"}, "postgresql-16=excluded", "", ""},
		{RuleSpec{Pattern: "postgresql"}, "", "", ""},
		{RuleSpec{Pattern: "*", OS: "windows"}, "", "", "guid=excluded"},
		{RuleSpec{Pattern: "*", OS: "linux"}, "postgresql-16=excluded vim=excluded", "postgresql-16=excluded", ""},
		{RuleSpec{Pattern: "KB5037772"}, "", "", "guid=excluded"},
		{RuleSpec{Pattern: "KB503777"}, "", "", ""},
		{RuleSpec{Pattern: "*cumulative*"}, "", "", "guid=excluded"},
	} {
		c.rule.Kind = ruleExclude
		r := addRule(t, s, c.rule)
		if a, b, w := kinds(t, s, db), kinds(t, s, web), kinds(t, s, win); a != c.db || b != c.web || w != c.wins {
			t.Errorf("%s: db %q, web %q, win %q", r.Label, a, b, w)
		}
		if err := s.st.DeleteRule(r.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHold(t *testing.T) {
	s := newTestServer(t)
	a := addManaged(t, s, "a", "apt", false, up("vim", "1"), sec("openssl", "1"))
	addRule(t, s, RuleSpec{Kind: ruleHold, Pattern: "*", Days: 7, SecurityExempt: true})
	want := func(w string) {
		t.Helper()
		if got := kinds(t, s, a); got != w {
			t.Fatalf("got %q, want %q", got, w)
		}
	}
	want("vim=held")
	age(t, s, 6)
	want("vim=held")
	// The clock is the fleet's, and rescanning doesn't restart it.
	b := addManaged(t, s, "b", "apt", false, up("vim", "1"))
	scan(t, s, a, up("vim", "1"))
	age(t, s, 1)
	want("")
	if got := kinds(t, s, b); got != "" {
		t.Fatalf("b: %q", got)
	}
	// A failed or empty scan doesn't either.
	if err := s.st.SaveInventory(a, proto.InventoryReport{Error: "boom", ScannedAt: now()}); err != nil {
		t.Fatal(err)
	}
	want("")
	scan(t, s, a)
	scan(t, s, b)
	if err := s.st.pruneSeen(); err != nil {
		t.Fatal(err)
	}
	scan(t, s, a, up("vim", "1"))
	want("")
	// A newer version does.
	scan(t, s, a, up("vim", "2"))
	want("vim=held")
	// The longest of several holds counts.
	age(t, s, 7)
	want("")
	addRule(t, s, RuleSpec{Kind: ruleHold, Pattern: "v*", Days: 30})
	want("vim=held")
	// Without a record an update can't be old enough.
	if _, err := s.st.db.Exec(`DELETE FROM update_seen`); err != nil {
		t.Fatal(err)
	}
	want("vim=held")
}

func TestApprovalAndPrecedence(t *testing.T) {
	s := newTestServer(t)
	a := addManaged(t, s, "a", "apt", false, up("vim", "1"))
	addRule(t, s, RuleSpec{Kind: ruleHold, Pattern: "*", Days: 7})
	key := updateKey{"apt", "vim", "1"}
	if ok, err := s.st.Approve(updateKey{"apt", "vim", "9"}, "me"); ok || err != nil {
		t.Errorf("approved an unknown version: %v %v", ok, err)
	}
	for range 2 { // approving twice is fine
		if ok, err := s.st.Approve(key, "me"); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	if got := kinds(t, s, a); got != "vim=approved" {
		t.Fatalf("got %q", got)
	}
	act, err := deploy(s, proto.PatchAll)
	if err != nil || act.LeftOut != nil {
		t.Fatalf("%v %+v", err, act)
	}
	if p := jobParams(t, s, act)["a"]; p.Policy.Allowed["vim"] != "1" {
		t.Errorf("params: %+v", p)
	}
	x := addRule(t, s, RuleSpec{Kind: ruleExclude, Pattern: "vim"})
	if got := kinds(t, s, a); got != "vim=excluded" {
		t.Fatalf("an exclusion must win: %q", got)
	}
	if err := s.st.DeleteRule(x.ID); err != nil {
		t.Fatal(err)
	}
	scan(t, s, a, up("vim", "2"))
	if got := kinds(t, s, a); got != "vim=held" {
		t.Fatalf("an approval is for one version: %q", got)
	}
}

func TestPolicyModes(t *testing.T) {
	s := newTestServer(t)
	addManaged(t, s, "a", "apt", false, up("vim", "1"), sec("postgresql-16", "1"), sec("openssl", "1"), up("new", "1"))
	addManaged(t, s, "clean", "apk", false, up("vim", "1"))
	addManaged(t, s, "old", "apt", true, up("vim", "1"))
	addManaged(t, s, "oldwin", "windows", true, proto.Update{ID: "g1", Name: "KB1111111", KB: "1111111"}, proto.Update{ID: "g2", Name: "KB2222222", KB: "2222222"})

	// Without rules nothing changes.
	act, err := deploy(s, proto.PatchAll)
	if err != nil {
		t.Fatal(err)
	}
	for h, p := range jobParams(t, s, act) {
		if !reflect.DeepEqual(p, proto.PatchParams{Mode: proto.PatchAll, Reboot: proto.RebootNever}) {
			t.Errorf("%s: %+v", h, p)
		}
	}
	if _, err := s.st.CancelAction(act.ID); err != nil {
		t.Fatal(err)
	}

	addRule(t, s, RuleSpec{Kind: ruleExclude, Pattern: "postgresql*"})
	addRule(t, s, RuleSpec{Kind: ruleHold, Pattern: "new", Days: 3})
	addRule(t, s, RuleSpec{Kind: ruleExclude, Pattern: "KB1111111"})
	for _, c := range []struct {
		mode     string
		packages []string
		want     map[string]string // host -> packages
		left     string
		old      int
	}{
		{proto.PatchAll, nil, map[string]string{"a": "vim openssl", "clean": "vim", "oldwin": "g2"}, "postgresql-16=excluded new=held KB1111111=excluded", 1},
		{proto.PatchSecurity, nil, map[string]string{"a": "openssl"}, "postgresql-16=excluded", 0},
		{proto.PatchSelected, []string{"vim", "new"}, map[string]string{"a": "vim", "clean": "vim"}, "new=held", 1},
	} {
		act, err := deploy(s, c.mode, c.packages...)
		if err != nil {
			t.Fatal(c.mode, err)
		}
		got := map[string]string{}
		for h, p := range jobParams(t, s, act) {
			got[h] = strings.Join(p.Packages, " ")
			if p.Mode != proto.PatchSelected || p.Policy == nil || p.Policy.Mode != c.mode {
				t.Errorf("%s on %s: %+v", c.mode, h, p)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: jobs %v", c.mode, got)
		}
		saved, err := s.st.leftOut(act.ID)
		if err != nil || !reflect.DeepEqual(saved, act.LeftOut) {
			t.Errorf("%s: stored %+v, returned %+v (%v)", c.mode, saved, act.LeftOut, err)
		}
		var left []string
		for _, u := range saved.Updates {
			left = append(left, u.Name+"="+u.Kind)
		}
		if strings.Join(left, " ") != c.left || len(saved.OldAgents) != c.old {
			t.Errorf("%s: left out %v, old agents %v", c.mode, left, saved.OldAgents)
		}
	}

	// Nothing is dropped silently.
	_, err = deploy(s, proto.PatchSelected, "postgresql-16")
	if err == nil || !strings.Contains(err.Error(), "postgresql-16 is excluded by the rule “Exclude postgresql*”") {
		t.Errorf("err = %v", err)
	}
}

func TestPolicyKeepsUnknownParams(t *testing.T) {
	s := newTestServer(t)
	id := addManaged(t, s, "a", "apt", false, up("vim", "1"), up("x", "1"))
	addRule(t, s, RuleSpec{Kind: ruleExclude, Pattern: "x"})
	e, err := s.st.Endpoint(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	job := JobSpec{EndpointID: id, Pending: true, Params: map[string]any{"mode": "all", "reboot": "always", "future": map[string]int{"n": 1}}}
	jobs, _, err := s.applyPolicy([]*Endpoint{e}, []JobSpec{job})
	if err != nil || len(jobs) != 1 || !jobs[0].Pending {
		t.Fatalf("%+v %v", jobs, err)
	}
	if got := mustJSON(jobs[0].Params); !strings.Contains(got, `"future":{"n":1}`) || !strings.Contains(got, `"reboot":"always"`) || !strings.Contains(got, `"packages":["vim"]`) {
		t.Errorf("params: %s", got)
	}
}

func TestPolicyRecheck(t *testing.T) {
	s := newTestServer(t)
	a := addManaged(t, s, "a", "apt", false, up("vim", "1"), up("nginx", "1"))
	addManaged(t, s, "b", "apt", false, up("nginx", "1"))
	addManaged(t, s, "old", "apt", true, up("vim", "1"))
	all, err := deploy(s, proto.PatchAll)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := deploy(s, proto.PatchSelected, "vim", "nginx")
	if err != nil {
		t.Fatal(err)
	}
	r := addRule(t, s, RuleSpec{Kind: ruleExclude, Pattern: "nginx"})
	for _, act := range []*Action{all, sel} {
		if p := jobParams(t, s, act)["a"]; strings.Join(p.Packages, " ") != "vim" || p.Policy == nil {
			t.Errorf("a: %+v", p)
		}
		jobs, _ := s.st.Jobs(act.ID, "", 10, true)
		for _, j := range jobs {
			if want := map[string]string{"a": "", "b": "nothing to install", "old": "too old"}[j.Hostname]; (j.Status == proto.StatusCancelled) != (want != "") || !strings.Contains(j.Output, want) {
				t.Errorf("%s: %s %q", j.Hostname, j.Status, j.Output)
			}
		}
		if l, _ := s.st.leftOut(act.ID); l == nil || len(l.Updates) != 1 || len(l.Updates[0].Endpoints) != 2 || len(l.OldAgents) != 1 {
			t.Errorf("left out: %s", mustJSON(l))
		}
	}
	// Loosening the rules restores a job that asked for everything, but not
	// what was taken out of a hand-picked list.
	if err := s.changePolicy(func() error { return s.st.DeleteRule(r.ID) }); err != nil {
		t.Fatal(err)
	}
	if p := jobParams(t, s, all)["a"]; p.Mode != proto.PatchAll || p.Policy != nil || p.Packages != nil {
		t.Errorf("all: %+v", p)
	}
	if p := jobParams(t, s, sel)["a"]; p.Mode != proto.PatchSelected || p.Policy != nil || strings.Join(p.Packages, " ") != "vim" {
		t.Errorf("selected: %+v", p)
	}
	// A running job is left alone.
	finish1, err := s.st.DispatchJobs(t.Context(), a)
	if err != nil || len(finish1) != 2 {
		t.Fatal(finish1, err)
	}
	addRule(t, s, RuleSpec{Kind: ruleExclude, Pattern: "*"})
	if st := jobStatuses(t, s.st, all.ID)[a]; st != proto.StatusRunning {
		t.Errorf("running job is now %s", st)
	}
}

func TestPolicyScheduled(t *testing.T) {
	s := newTestServer(t)
	addManaged(t, s, "a", "apt", false, up("vim", "1"), up("nginx", "1"))
	sc := addSchedule(t, s, ScheduleSpec{
		Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all"}`), WindowMinutes: 60,
		Freq: freqWeekly, Days: []int{0, 1, 2, 3, 4, 5, 6}, Time: "02:00", TZ: "UTC",
	}, now()+3600)
	// Rules count when the schedule runs, not when it is saved.
	addRule(t, s, RuleSpec{Kind: ruleExclude, Pattern: "nginx"})
	act, _, err := s.runSchedule(sc, now()+3600)
	if err != nil {
		t.Fatal(err)
	}
	if p := jobParams(t, s, act)["a"]; strings.Join(p.Packages, " ") != "vim" || act.LeftOut == nil {
		t.Errorf("%+v, left out %+v", p, act.LeftOut)
	}
	if _, err := s.st.CancelAction(act.ID); err != nil {
		t.Fatal(err)
	}
	addRule(t, s, RuleSpec{Kind: ruleHold, Pattern: "*", Days: 7})
	if _, _, err := s.runSchedule(sc, now()+3600); err == nil {
		t.Fatal("ran although everything is blocked")
	}
	if got := reload(t, s, sc).LastResult; !strings.Contains(got, "vim 1 is held until") || !strings.Contains(got, "nginx is excluded") {
		t.Errorf("last result: %s", got)
	}
}

func TestSeenRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st}
	a := addManaged(t, s, "a", "apt", false, up("vim", "1"))
	b := addManaged(t, s, "b", "apt", false, up("vim", "1"), up("gone", "1"))
	// As if the database came from a version without patch rules.
	t0 := now()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.st.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DROP TABLE update_seen`)
	exec(`UPDATE endpoints SET first_seen=?, scanned_at=CASE id WHEN ? THEN ? ELSE ? END`, t0-90*86400, a, t0-5*86400, t0-2*86400)
	st.Close()
	if s.st, err = OpenStore(path); err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	first := func(id string) (v int64) {
		_ = s.st.db.QueryRow(`SELECT first_seen FROM update_seen WHERE pkg_manager='apt' AND update_id=?`, id).Scan(&v)
		return v
	}
	if first("vim") != t0-5*86400 || first("gone") != t0-2*86400 {
		t.Fatalf("first seen: vim %d, gone %d days ago", (t0-first("vim"))/86400, (t0-first("gone"))/86400)
	}

	if _, err := s.st.Approve(updateKey{"apt", "gone", "1"}, "me"); err != nil {
		t.Fatal(err)
	}
	scan(t, s, b, up("vim", "1"))
	exec(`UPDATE update_seen SET last_seen=?`, t0-29*86400)
	if err := s.st.pruneSeen(); err != nil || first("gone") == 0 {
		t.Fatalf("forgotten too early (%v)", err)
	}
	exec(`UPDATE update_seen SET last_seen=?`, t0-31*86400)
	if err := s.st.pruneSeen(); err != nil {
		t.Fatal(err)
	}
	// vim is still on an endpoint's list, however long ago that was reported.
	if first("vim") == 0 || first("gone") != 0 {
		t.Errorf("after pruning: vim %d, gone %d", first("vim"), first("gone"))
	}
	var n int
	if _ = s.st.db.QueryRow(`SELECT count(*) FROM patch_approvals`).Scan(&n); n != 0 {
		t.Error("the approval outlived its version")
	}
}

func TestPolicyAPI(t *testing.T) {
	s := newTestServer(t)
	id := addManaged(t, s, "a", "apt", false, up("vim", "1"), up("nginx", "1"))
	tok, _ := s.st.CreateSession("admin", time.Hour)
	call := func(method, path, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		r.Header.Set("X-Ranium", "1")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s %s %s: %d %s", method, path, body, w.Code, w.Body)
		}
		return w.Body.String()
	}
	contains := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("no %s in %s", w, out)
			}
		}
	}
	call("POST", "/api/patch-rules", `{"kind":"exclude","pattern":"a;b"}`, 400)
	call("POST", "/api/patch-rules", `{"kind":"hold","pattern":"*"}`, 400)
	call("PUT", "/api/patch-rules/9", `{"kind":"exclude","pattern":"x"}`, 404)
	call("PUT", "/api/patch-rules/0", `{"kind":"exclude","pattern":"x"}`, 404)
	contains(call("POST", "/api/patch-rules", `{"kind":"hold","pattern":"*","days":7,"note":"soak"}`, 200), `"id":1`, `"created_by":"admin"`)
	contains(call("PUT", "/api/patch-rules/1", `{"kind":"hold","pattern":"v*","days":7,"note":"soak"}`, 200), `"label":"Hold v* for 7 days"`)
	contains(call("GET", "/api/patch-rules", "", 200), `"pattern":"v*"`, `"old_agents":[]`)
	contains(call("GET", "/api/patches", "", 200), `"kind":"held"`, `"note":"soak"`)
	contains(call("GET", "/api/endpoints/"+id, "", 200), `"update_policy":{"vim":{"kind":"held"`)
	contains(call("POST", "/api/patches/preview", `{"kind":"patch","params":{"mode":"all"}}`, 200), `"endpoints":1`, `"left_out"`, `"id":"vim"`)
	contains(call("POST", "/api/patches/preview", `{"kind":"patch","params":{"mode":"selected","packages":["vim"]}}`, 200), `"endpoints":0`, "vim 1 is held until")
	call("POST", "/api/patches/preview", `{"kind":"reboot"}`, 400)
	if n := actionCount(t, s); n != 0 {
		t.Errorf("previews created %d action(s)", n)
	}
	var made struct{ Action Action }
	_ = json.Unmarshal([]byte(call("POST", "/api/actions", `{"kind":"patch","params":{"mode":"all"}}`, 200)), &made)
	contains(call("GET", fmt.Sprintf("/api/actions/%d", made.Action.ID), "", 200), `"left_out":{"updates":[{"id":"vim"`)

	call("POST", "/api/patch-approvals", `{"pkg_manager":"apt","id":"vim","versions":["2"]}`, 400)
	call("POST", "/api/patch-approvals", `{"pkg_manager":"apt","id":"vim"}`, 400)
	call("POST", "/api/patch-approvals", `{"pkg_manager":"apt","id":"vim","versions":["1"]}`, 200)
	contains(call("GET", "/api/patches", "", 200), `"kind":"approved"`)
	call("POST", "/api/patch-approvals/revoke", `{"pkg_manager":"apt","id":"vim","versions":["1"]}`, 200)
	contains(call("GET", "/api/patches", "", 200), `"kind":"held"`)
	call("DELETE", "/api/patch-rules/1", "", 200)
	if out := call("GET", "/api/patches", "", 200); strings.Contains(out, `"policy"`) {
		t.Errorf("still judged after deleting the rule: %s", out)
	}
}
