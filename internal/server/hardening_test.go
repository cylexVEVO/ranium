package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ranium/internal/proto"
)

func checked(id string, evidence ...string) proto.CheckResult {
	r := proto.CheckResult{ID: id, Status: proto.CheckPass, Evidence: evidence}
	if len(evidence) > 0 {
		r.Status = proto.CheckFail
	}
	return r
}

// reportHardening sends a report the way an agent does.
func reportHardening(t *testing.T, s *Server, host string, rep proto.HardeningReport) string {
	t.Helper()
	id, token, err := s.st.Enroll("machine-"+host, host)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rep)
	r := httptest.NewRequest("POST", "/api/agent/hardening", bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	return id
}

// statuses returns the endpoints per status of a check.
func statuses(t *testing.T, s *Server, check string) map[string]int {
	t.Helper()
	var l struct{ Checks []checkSummary }
	if code := getJSON(t, s, "/api/hardening", &l); code != http.StatusOK {
		t.Fatalf("list: %d", code)
	}
	for _, c := range l.Checks {
		if c.ID == check {
			return c.Counts
		}
	}
	return nil
}

func TestHardeningReports(t *testing.T) {
	s := newTestServer(t)
	many := make([]string, 30)
	for i := range many {
		many[i] = string(rune('a' + i))
	}
	a := reportHardening(t, s, "a", proto.HardeningReport{CheckedAt: 100, Results: []proto.CheckResult{
		checked("firewall", "x\x00y"), checked("empty-passwords", "josh"), checked("docker-socket"), checked("root-run-files", many...),
		checked("from-the-future", "z"), checked("firewall"), {ID: "secure-boot", Status: "accepted"},
	}})
	reportHardening(t, s, "b", proto.HardeningReport{CheckedAt: now() + 1000, Results: []proto.CheckResult{{ID: "firewall", Status: proto.CheckUnknown, Detail: "no access"}, checked("empty-passwords")}})
	enroll(t, s.st, "silent")

	var l struct {
		Checks                         []checkSummary
		Endpoints, Reporting, Affected int
	}
	getJSON(t, s, "/api/hardening", &l)
	if l.Endpoints != 3 || l.Reporting != 2 || l.Affected != 1 || len(l.Checks) != 4 || l.Checks[0].Severity != "critical" || l.Checks[0].ID != "empty-passwords" {
		t.Errorf("got %+v", l)
	}
	if c := statuses(t, s, "firewall"); c[proto.CheckFail] != 1 || c[proto.CheckUnknown] != 1 || c[proto.CheckPass] != 0 {
		t.Errorf("firewall counts %v", c)
	}
	var d struct {
		Endpoints []struct {
			Endpoint epRef
			Result   hardeningResult
		}
	}
	getJSON(t, s, "/api/hardening/root-run-files", &d)
	if len(d.Endpoints) != 1 || len(d.Endpoints[0].Result.Evidence) != proto.MaxCheckEvidence || d.Endpoints[0].Result.More != 10 {
		t.Errorf("got %+v", d)
	}
	if code := getJSON(t, s, "/api/hardening/nope", nil); code != http.StatusNotFound {
		t.Errorf("unknown check: %d", code)
	}

	// Since moves only when the status does.
	since := func(check string) int64 {
		t.Helper()
		hosts, err := s.st.hardening(a)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range hosts[a].Results {
			if r.ID == check {
				return r.Since
			}
		}
		t.Fatalf("no result for %s", check)
		return 0
	}
	reportHardening(t, s, "a", proto.HardeningReport{CheckedAt: 200, Results: []proto.CheckResult{checked("firewall", "other"), checked("empty-passwords")}})
	if f, e := since("firewall"), since("empty-passwords"); f != 100 || e != 200 {
		t.Errorf("since %d and %d", f, e)
	}

	if err := s.st.DeleteEndpoint(a); err != nil {
		t.Fatal(err)
	}
	if hosts, _ := s.st.hardening(""); len(hosts) != 1 {
		t.Errorf("%d reports left", len(hosts))
	}
}

func TestHardeningAccept(t *testing.T) {
	s := newTestServer(t)
	report := func(host string, evidence ...string) string {
		t.Helper()
		return reportHardening(t, s, host, proto.HardeningReport{CheckedAt: now(), Results: []proto.CheckResult{checked("exposed-services", evidence...)}})
	}
	accept := func(path, id string, evidence ...string) int {
		t.Helper()
		return callJSON(t, s, "POST", "/api/hardening/exposed-services/"+path, acceptReq{EndpointID: id, Note: "known", Evidence: evidence}, nil)
	}
	expect := func(what string, open, accepted, misconfigured int) {
		t.Helper()
		c := statuses(t, s, "exposed-services")
		n, err := s.st.misconfigured()
		if err != nil || c[proto.CheckFail] != open || c[checkAccepted] != accepted || n != misconfigured {
			t.Errorf("%s: %v, %d misconfigured, %v", what, c, n, err)
		}
	}
	a := report("a", "etcd", "redis")
	report("b", "redis")
	expect("at first", 2, 0, 2)

	if code := accept("accept", a, "redis"); code != http.StatusConflict {
		t.Errorf("accepted something that wasn't shown: %d", code)
	}
	if code := accept("accept", a, "etcd", "redis"); code != http.StatusOK {
		t.Fatalf("accept: %d", code)
	}
	expect("accepted on a", 1, 1, 1)
	report("a", "redis")
	expect("one problem fewer", 1, 1, 1)
	report("a", "docker", "redis")
	expect("a new problem", 2, 0, 2)

	if code := accept("accept", ""); code != http.StatusOK {
		t.Fatalf("accept for all: %d", code)
	}
	expect("accepted for all", 0, 2, 0)
	if code := accept("unaccept", ""); code != http.StatusOK {
		t.Fatalf("unaccept: %d", code)
	}
	expect("open again", 2, 0, 2)
	report("a")
	if code := accept("accept", a); code != http.StatusConflict {
		t.Errorf("accepted a passing check: %d", code)
	}
}

func TestHardeningAction(t *testing.T) {
	s := newTestServer(t)
	old, current := enroll(t, s.st, "old"), enroll(t, s.st, "new")
	if _, _, err := s.startAction(createActionReq{Kind: proto.JobHardening, EndpointIDs: []string{old}}, "admin"); err == nil {
		t.Error("an agent that is too old was asked")
	}
	if err := s.st.Checkin(current, proto.CheckinRequest{Info: proto.SystemInfo{Hostname: "new", Hardening: proto.HardeningVersion}}); err != nil {
		t.Fatal(err)
	}
	a, skipped, err := s.startAction(createActionReq{Kind: proto.JobHardening}, "admin")
	if err != nil || skipped != 1 {
		t.Fatalf("skipped %d, %v", skipped, err)
	}
	if jobs, _ := s.st.Jobs(a.ID, "", 10, false); len(jobs) != 1 || jobs[0].EndpointID != current {
		t.Errorf("got %d jobs", len(jobs))
	}
}
