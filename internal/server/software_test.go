package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ranium/internal/proto"
)

func pkg(name, version, source string) proto.Software {
	return proto.Software{Name: name, Version: version, Arch: "amd64", Source: source, SourceVersion: version}
}

func saveSoftware(t *testing.T, s *Server, id, platform, version string, items ...proto.Software) {
	t.Helper()
	kind := map[string]string{"alpine": proto.SoftwareAPK, "rocky": proto.SoftwareRPM, "almalinux": proto.SoftwareRPM, "fedora": proto.SoftwareRPM, "redhat": proto.SoftwareRPM, "windows": proto.SoftwareWindows}[platform]
	if kind == "" {
		kind = proto.SoftwareDeb
	}
	rep := &proto.SoftwareReport{Hash: fmt.Sprintf("%x", len(items)) + randToken(4), Kind: kind, Platform: platform, PlatformVersion: version, CollectedAt: now(), Items: items}
	if err := s.st.SaveSoftware(id, rep); err != nil {
		t.Fatal(err)
	}
}

// getJSON calls a console endpoint as a signed-in user.
func getJSON(t *testing.T, s *Server, path string, v any) int {
	t.Helper()
	return callJSON(t, s, "GET", path, nil, v)
}

func callJSON(t *testing.T, s *Server, method, path string, body, v any) int {
	t.Helper()
	tok, err := s.st.CreateSession("admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("X-Ranium", "1")
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if v != nil && w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
			t.Fatalf("%s: %v in %s", path, err, w.Body)
		}
	}
	return w.Code
}

type softwareList struct {
	Total, Reporting, Endpoints int
	Items                       []softwareGroup
}

func searchSoftware(t *testing.T, s *Server, q string) softwareList {
	t.Helper()
	var l softwareList
	if code := getJSON(t, s, "/api/software?q="+url.QueryEscape(q), &l); code != http.StatusOK {
		t.Fatalf("search %q: status %d", q, code)
	}
	return l
}

func TestSoftwareSearch(t *testing.T) {
	s := newTestServer(t)
	a, b, c := enroll(t, s.st, "a"), enroll(t, s.st, "b"), enroll(t, s.st, "c")
	enroll(t, s.st, "silent")
	saveSoftware(t, s, a, "ubuntu", "24.04", pkg("libssl3t64", "3.0.13-0ubuntu3.1", "openssl"), pkg("openssl", "3.0.13-0ubuntu3.1", "openssl"), pkg("bash", "5.2", "bash"))
	saveSoftware(t, s, b, "ubuntu", "24.04", pkg("openssl", "3.0.13-0ubuntu3.4", "openssl"), pkg("bash", "5.2", "bash"))
	saveSoftware(t, s, c, "debian", "11", pkg("openssl", "1:1.3.0-1", "openssl"), pkg("bash", "5.2", "bash"), pkg("python3.12", "1", "python3.12"))

	if l := searchSoftware(t, s, ""); l.Total != 4 || l.Reporting != 3 || l.Endpoints != 4 || l.Items[0].Name != "bash" || l.Items[0].Endpoints != 3 || l.Items[0].VersionCount != 1 {
		t.Errorf("everything: %+v", l)
	}
	l := searchSoftware(t, s, "OpenSSL 3.0")
	if l.Total != 2 || l.Items[0].Name != "openssl" || l.Items[0].Endpoints != 2 || l.Items[0].VersionCount != 2 || l.Items[1].Name != "libssl3t64" {
		t.Errorf("openssl 3.0: %+v", l)
	}
	for q, want := range map[string]int{"openssl 1.3": 1, "openssl 1:1.3": 1, "3.12": 1, "nothing": 0, "openssl bash": 0, `%_'"`: 0} {
		if l := searchSoftware(t, s, q); l.Total != want {
			t.Errorf("%q: %d results, want %d", q, l.Total, want)
		}
	}

	var d struct{ Versions []softwareVersion }
	if code := getJSON(t, s, "/api/software/detail?kind=deb&name=openssl", &d); code != 200 || len(d.Versions) != 3 || len(d.Versions[0].Endpoints) != 1 {
		t.Errorf("detail: %d %+v", code, d)
	}
	if code := getJSON(t, s, "/api/software/detail?kind=rpm&name=openssl", nil); code != http.StatusNotFound {
		t.Errorf("wrong kind: status %d", code)
	}

	var e struct {
		CollectedAt  int64 `json:"collected_at"`
		Count, Total int
		Items        []proto.Software
	}
	getJSON(t, s, "/api/endpoints/"+a+"/software?q=openssl", &e)
	if e.Count != 3 || e.Total != 2 || e.Items[0].Name != "libssl3t64" || e.CollectedAt == 0 {
		t.Errorf("endpoint: %+v", e)
	}
}

func TestSoftwareStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	open := func() *Server {
		st, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return &Server{st: st, opt: Options{CheckinInterval: time.Minute}}
	}
	s := open()
	rows := func(table string) (n int) {
		if err := s.st.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	a, b := enroll(t, s.st, "a"), enroll(t, s.st, "b")
	saveSoftware(t, s, a, "debian", "12", pkg("x", "1", "x"), pkg("y", "1", "y"))
	saveSoftware(t, s, b, "debian", "12", pkg("x", "1", "x"), pkg("y", "2", "y"))
	if n := rows("software_items"); n != 3 {
		t.Errorf("%d items, want the shared one stored once", n)
	}

	// An upgrade replaces the list; the old version is cleaned up.
	saveSoftware(t, s, a, "debian", "12", pkg("x", "1", "x"), pkg("y", "3", "y"))
	if err := s.st.Housekeep(time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := rows("software_items"); n != 3 {
		t.Errorf("%d items after an upgrade", n)
	}

	// Everything is still there after a restart.
	s.st.Close()
	s = open()
	defer func() { s.st.Close() }()
	if h := s.st.sw.hosts[a]; h == nil || len(h.items) != 2 || h.Platform != "debian" {
		t.Fatalf("reloaded: %+v", h)
	}
	for _, it := range s.st.sw.items {
		if want := map[string]int{"x": 2, "y": 1}[it.Name]; it.hosts.count() != want {
			t.Errorf("%s %s on %d endpoints, want %d", it.Name, it.Version, it.hosts.count(), want)
		}
	}

	// Deleting an endpoint removes its software, also for a report that was
	// already on its way.
	if err := s.st.DeleteEndpoint(a); err != nil {
		t.Fatal(err)
	}
	if err := s.st.SaveSoftware(a, &proto.SoftwareReport{Hash: "h", Kind: proto.SoftwareDeb, Items: []proto.Software{{Name: "late"}}}); err == nil {
		t.Error("saved software for a deleted endpoint")
	}
	if err := s.st.Housekeep(time.Hour); err != nil {
		t.Fatal(err)
	}
	if h, i := rows("software_hosts"), rows("software_items"); h != 1 || i != 2 || len(s.st.sw.items) != 2 || len(s.st.sw.hosts) != 1 {
		t.Errorf("after deleting: %d hosts, %d items, %d in memory", h, i, len(s.st.sw.items))
	}
}

func TestSoftwareReporting(t *testing.T) {
	s := newTestServer(t)
	id, token, err := s.st.Enroll("machine-1", "host")
	if err != nil {
		t.Fatal(err)
	}
	call := func(path string, body, v any) int {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if v != nil {
			_ = json.Unmarshal(w.Body.Bytes(), v)
		}
		return w.Code
	}
	wanted := func(st *proto.SoftwareStatus) bool {
		t.Helper()
		var resp proto.CheckinResponse
		if code := call("/api/agent/checkin", proto.CheckinRequest{Software: st}, &resp); code != 200 {
			t.Fatalf("checkin: %d", code)
		}
		return resp.WantSoftware
	}
	start := now() - 100
	rep := proto.SoftwareReport{Hash: "aa", Kind: proto.SoftwareDeb, CollectedAt: start, Items: []proto.Software{{Name: "x", Version: "1"}, {Name: "x", Version: "1"}, {Name: "\x01"}}}

	if wanted(nil) {
		t.Error("asked an older agent for software")
	}
	if !wanted(&proto.SoftwareStatus{Hash: "aa", CollectedAt: start}) {
		t.Error("didn't ask for the first list")
	}
	if code := call("/api/agent/software", rep, nil); code != 200 {
		t.Fatalf("software: %d", code)
	}
	if h := s.st.sw.hosts[id]; len(h.items) != 1 {
		t.Errorf("kept duplicates or nameless items: %d", len(h.items))
	}
	if wanted(&proto.SoftwareStatus{Hash: "aa", CollectedAt: start + 50}) {
		t.Error("asked again for an unchanged list")
	}
	if at := s.st.sw.hosts[id].CollectedAt; at != start+50 {
		t.Errorf("collected at %d, want the newer time", at)
	}
	if !wanted(&proto.SoftwareStatus{Hash: "bb", CollectedAt: start + 60}) {
		t.Error("didn't ask for a changed list")
	}
	// The server lost its copy.
	if _, err := s.st.db.Exec(`DELETE FROM software_hosts`); err != nil {
		t.Fatal(err)
	}
	if err := s.st.loadSoftware(); err != nil {
		t.Fatal(err)
	}
	if !wanted(&proto.SoftwareStatus{Hash: "aa", CollectedAt: start + 70}) {
		t.Error("didn't ask for a lost list")
	}

	bad := rep
	bad.Kind = "other"
	if code := call("/api/agent/software", bad, nil); code != http.StatusBadRequest {
		t.Errorf("unknown kind: %d", code)
	}
	long := rep
	long.Items = []proto.Software{{Name: strings.Repeat("n", 5000)}}
	if code := call("/api/agent/software", long, nil); code != 200 || len(s.st.sw.hosts[id].items[0].Name) != proto.MaxSoftwareField {
		t.Error("long names aren't cut")
	}
	huge := rep
	huge.Items = []proto.Software{{Name: strings.Repeat("n", maxSoftwareBody)}}
	if code := call("/api/agent/software", huge, nil); code != http.StatusBadRequest {
		t.Errorf("huge body: %d", code)
	}
}
