package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"ranium/internal/proto"
)

// newVulnServer returns a server with matching turned on, using the mirror.
func newVulnServer(t *testing.T, m *osvMirror) *Server {
	t.Helper()
	s := newTestServer(t)
	adv, err := newAdvisories(Options{DataDir: t.TempDir(), AdvisoryURL: m.URL})
	if err != nil {
		t.Fatal(err)
	}
	s.adv, s.vulns = adv, newVulnMatcher(s.st, adv)
	t.Cleanup(func() { adv.remove() })
	if err := adv.open(); err != nil {
		t.Fatal(err)
	}
	return s
}

func refreshVulns(t *testing.T, s *Server) {
	t.Helper()
	s.adv.poke(true)
	s.adv.refreshDue(context.Background(), s.vulns.wanted())
	if err := s.vulns.update(); err != nil {
		t.Fatal(err)
	}
}

type endpointVulnReply struct {
	Enabled, Ready   bool
	Status, Reason   string
	Counts           map[string]int
	CVEs, Fixable    int
	Uncovered, Total int
	Items            []endpointVuln
}

func vulnsOf(t *testing.T, s *Server, id string) endpointVulnReply {
	t.Helper()
	var r endpointVulnReply
	getJSON(t, s, "/api/endpoints/"+id+"/vulnerabilities?limit=500", &r)
	return r
}

// brief is "CVE-… severity version>fixed", in order of the CVE id.
func (r endpointVulnReply) brief() string {
	var out []string
	for _, v := range r.Items {
		for _, a := range v.Affected {
			s := v.ID[len("CVE-2026-"):] + " " + v.Severity + " " + a.Version + ">" + a.Fixed
			if a.Pro {
				s += " pro"
			}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

const (
	cvssHigh  = `"severity":[{"type":"CVSS_V3","score":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]`
	ubuntuLow = `"severity":[{"type":"Ubuntu","score":"low"}]`
)

func rpmPkg(name, version, source, sourceVersion, vendor, module string) proto.Software {
	return proto.Software{Name: name, Version: version, Source: source, SourceVersion: sourceVersion, Publisher: vendor, Module: module}
}

func TestMatching(t *testing.T) {
	m := newMirror(t)
	m.set(t, "Debian", map[string]string{
		"DEBIAN-CVE-2026-0001": record("DEBIAN-CVE-2026-0001", cvssHigh, "Debian:12|openssl|introduced=0 fixed=3.0.11-1~deb12u2"),
		"DEBIAN-CVE-2026-0002": record("DEBIAN-CVE-2026-0002", "", "Debian:12|openssl|introduced=0"),
		"DEBIAN-CVE-2026-0003": record("DEBIAN-CVE-2026-0003", cvssHigh, "Debian:12|openssl|introduced=0 fixed=3.0.9-1", "Debian:13|openssl|introduced=0"),
		"DEBIAN-CVE-2026-0004": record("DEBIAN-CVE-2026-0004", cvssHigh, "Debian:12|linux|introduced=0 fixed=6.1.60-1"),
		"DEBIAN-CVE-2026-0005": record("DEBIAN-CVE-2026-0005", cvssHigh, "Debian:12|libssl3|introduced=0"), // a binary package's name
		"DSA-1":                record("DSA-1", `"upstream":["CVE-2026-0009"]`, "Debian:12|openssl|introduced=0 fixed=99"),
	})
	m.set(t, "Ubuntu", map[string]string{
		"UBUNTU-CVE-2026-0001": record("UBUNTU-CVE-2026-0001", ubuntuLow, "Ubuntu:24.04:LTS|openssl|introduced=0 fixed=3.0.13-0ubuntu3.5"),
		"UBUNTU-CVE-2026-0002": record("UBUNTU-CVE-2026-0002", ubuntuLow, "Ubuntu:24.04:LTS|zlib|introduced=0", "Ubuntu:Pro:24.04:LTS|zlib|introduced=0 fixed=1.3-1ubuntu1+esm1"),
		"UBUNTU-CVE-2026-0003": record("UBUNTU-CVE-2026-0003", ubuntuLow, "Ubuntu:Pro:24.04:LTS|ffmpeg|introduced=0 fixed=6.1-1ubuntu1+esm1"),
		"UBUNTU-CVE-2026-0004": record("UBUNTU-CVE-2026-0004", ubuntuLow, "Ubuntu:24.04:LTS|linux|introduced=0 fixed=6.8.0-40.40"),
		"UBUNTU-CVE-2026-0005": record("UBUNTU-CVE-2026-0005", ubuntuLow, "Ubuntu:Pro:FIPS-updates:24.04:LTS|openssl|introduced=0 fixed=99"),
	})
	m.set(t, "Alpine", map[string]string{
		"ALPINE-CVE-2026-0001": record("ALPINE-CVE-2026-0001", cvssHigh, "Alpine:v3.21|openssl|introduced=0 fixed=3.3.3-r1"),
		"ALPINE-CVE-2026-0002": record("ALPINE-CVE-2026-0002", cvssHigh, "Alpine:v3.21|openssl|introduced=0 fixed=0"),
		"ALPINE-CVE-2026-0003": record("ALPINE-CVE-2026-0003", cvssHigh, "Alpine:v3.21|openssl|introduced=3.3.9 fixed=3.4.0-r0"),
	})
	m.set(t, "AlmaLinux", map[string]string{
		"ALSA-2026:1": record("ALSA-2026:1", `"summary":"Important: openssl security update","related":["CVE-2026-0001","CVE-2026-0002"]`, "AlmaLinux:9|openssl-libs|introduced=0 fixed=1:3.0.7-25.el9_3"),
		"ALSA-2026:2": record("ALSA-2026:2", `"summary":"Critical: openssl security update","related":["CVE-2026-0002"]`, "AlmaLinux:9|openssl-libs|introduced=0 fixed=1:3.0.7-28.el9_4"),
		"ALSA-2026:3": record("ALSA-2026:3", `"summary":"Moderate: nodejs:18 security update","related":["CVE-2026-0003"]`, "AlmaLinux:9|nodejs|introduced=0 fixed=1:18.19.0-1.module_el9.3.0"),
	})
	m.set(t, "Rocky Linux", map[string]string{
		"RLSA-2026:1": record("RLSA-2026:1", `"summary":"Important: openssl security update","upstream":["CVE-2026-0001"]`, "Rocky Linux:9|openssl|introduced=0 fixed=1:3.0.7-25.el9_3"),
		"RLSA-2026:2": record("RLSA-2026:2", `"summary":"Low: bind security update","upstream":["CVE-2026-0002"]`, "Rocky Linux:9|bind-libs|introduced=0 fixed=32:9.16.23-15.el9"),
	})
	s := newVulnServer(t, m)

	for _, c := range []struct {
		name, platform, version string
		pkg                     proto.Software
		want                    string
		uncovered               int
	}{
		{"source package, backported fix", "debian", "12.1", pkg("libssl3", "3.0.11-1~deb12u1", "openssl"), "0001 high 3.0.11-1~deb12u1>3.0.11-1~deb12u2; 0002 unknown 3.0.11-1~deb12u1>", 0},
		{"fixed, one CVE remains open", "debian", "12.1", pkg("libssl3", "3.0.11-1~deb12u2", "openssl"), "0002 unknown 3.0.11-1~deb12u2>", 0},
		{"unrelated binary with the source's name", "debian", "12.1", pkg("openssl", "1", "other"), "", 0},
		{"signed kernel", "debian", "12.1", proto.Software{Name: "linux-image-6.1.0-13-amd64", Version: "6.1.55-1", Source: "linux-signed-amd64", SourceVersion: "6.1.55+1"}, "0004 high 6.1.55-1>6.1.60-1", 0},
		{"kernel headers", "debian", "12.1", pkg("linux-libc-dev", "6.1.55-1", "linux"), "", 0},
		{"ubuntu's own rating", "ubuntu", "24.04", pkg("libssl3t64", "3.0.13-0ubuntu3.4", "openssl"), "0001 low 3.0.13-0ubuntu3.4>3.0.13-0ubuntu3.5", 0},
		{"only fixed in Pro", "ubuntu", "24.04", pkg("zlib1g", "1.3-1ubuntu1", "zlib"), "0002 low 1.3-1ubuntu1>1.3-1ubuntu1+esm1 pro", 0},
		{"Pro fix installed", "ubuntu", "24.04", pkg("zlib1g", "1.3-1ubuntu1+esm1", "zlib"), "", 0},
		{"only listed for Pro", "ubuntu", "24.04", pkg("ffmpeg", "6.1-1ubuntu1", "ffmpeg"), "0003 low 6.1-1ubuntu1>6.1-1ubuntu1+esm1 pro", 0},
		{"FIPS build", "ubuntu", "24.04", pkg("libssl3t64", "3.0.13-0ubuntu3+Fips1", "openssl"), "", 1},
		{"ubuntu signed kernel", "ubuntu", "24.04", proto.Software{Name: "linux-image-6.8.0-31-generic", Version: "6.8.0-31.31", Source: "linux-signed", SourceVersion: "6.8.0-31.31"}, "0004 low 6.8.0-31.31>6.8.0-40.40", 0},
		{"alpine origin, never affected, not yet introduced", "alpine", "3.21.3", pkg("libssl3", "3.3.3-r0", "openssl"), "0001 high 3.3.3-r0>3.3.3-r1", 0},
		{"alma binary, latest of two advisories", "almalinux", "9.3", rpmPkg("openssl-libs", "1:3.0.7-20.el9", "openssl", "1:3.0.7-20.el9", "AlmaLinux", ""), "0001 high 1:3.0.7-20.el9>1:3.0.7-25.el9_3; 0002 critical 1:3.0.7-20.el9>1:3.0.7-28.el9_4", 0},
		{"alma, first advisory installed", "almalinux", "9.3", rpmPkg("openssl-libs", "1:3.0.7-25.el9_3", "openssl", "1:3.0.7-25.el9_3", "AlmaLinux", ""), "0002 critical 1:3.0.7-25.el9_3>1:3.0.7-28.el9_4", 0},
		{"same module stream", "almalinux", "9.3", rpmPkg("nodejs", "1:18.18.0-1.module_el9.3.0", "", "", "AlmaLinux", "nodejs:18"), "0003 medium 1:18.18.0-1.module_el9.3.0>1:18.19.0-1.module_el9.3.0", 0},
		{"another module stream", "almalinux", "9.3", rpmPkg("nodejs", "1:16.20.0-1.module_el9.3.0", "", "", "AlmaLinux", "nodejs:16"), "", 0},
		{"no module", "almalinux", "9.3", rpmPkg("nodejs", "1:16.20.0-1.el9", "", "", "AlmaLinux", ""), "", 0},
		{"module of unknown stream", "almalinux", "9.3", rpmPkg("nodejs", "1:16.20.0-1.module_el9", "", "", "AlmaLinux", ""), "", 1},
		{"third-party package", "almalinux", "9.3", rpmPkg("openssl-libs", "1:3.0.0-1", "", "", "Someone Else", ""), "", 1},
		{"rocky by source", "rocky", "9.3", rpmPkg("openssl-libs", "1:3.0.7-20.el9", "openssl", "1:3.0.7-20.el9", "Rocky Enterprise Software Foundation", ""), "0001 high 1:3.0.7-20.el9>1:3.0.7-25.el9_3", 0},
		{"rocky by binary", "rocky", "9.3", rpmPkg("bind-libs", "32:9.16.23-14.el9", "bind", "32:9.16.23-14.el9", "Rocky Enterprise Software Foundation", ""), "0002 low 32:9.16.23-14.el9>32:9.16.23-15.el9", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := enroll(t, s.st, strings.ReplaceAll(c.name, " ", "-"))
			saveSoftware(t, s, id, c.platform, c.version, c.pkg)
			refreshVulns(t, s)
			r := vulnsOf(t, s, id)
			if r.Status != coverFull {
				t.Fatalf("status %q: %s", r.Status, r.Reason)
			}
			if got := r.brief(); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
			if r.Uncovered != c.uncovered {
				t.Errorf("uncovered %d, want %d", r.Uncovered, c.uncovered)
			}
		})
	}

	// Nothing about the software may be in any request.
	for _, r := range m.requests {
		if strings.Contains(r, "ssl") || strings.Contains(r, "?") || !strings.Contains(r, "ranium-server") || strings.Contains(r, "test") {
			t.Errorf("request says too much: %s", r)
		}
	}
}

func TestVulnCoverage(t *testing.T) {
	m := newMirror(t)
	files := map[string]string{}
	for i := range 40 {
		id := fmt.Sprintf("DEBIAN-CVE-2026-%04d", i+1)
		files[id] = record(id, "", "Debian:13|openssl|introduced=0")
	}
	files["DEBIAN-CVE-2026-0099"] = record("DEBIAN-CVE-2026-0099", "", "Debian:12|openssl|introduced=0")
	files["DEBIAN-CVE-2026-0100"] = record("DEBIAN-CVE-2026-0100", `"withdrawn":"2026-11-02T00:00:00Z"`, "Debian:11|openssl|introduced=0")
	m.set(t, "Debian", files)
	s := newVulnServer(t, m)
	add := func(name, platform, version string) string {
		id := enroll(t, s.st, name)
		saveSoftware(t, s, id, platform, version, pkg("openssl", "1", "openssl"))
		return id
	}
	want := map[string]string{
		add("current", "debian", "13.1"):        coverFull,
		add("old", "debian", "12.1"):            coverEnded,
		add("older", "debian", "11.1"):          coverNone,
		add("testing", "debian", "forky/sid"):   coverNone,
		add("fedora", "fedora", "43"):           coverNone,
		add("rhel", "redhat", "9.4"):            coverNone,
		add("windows", "windows", "10.0.26100"): coverNone,
		add("no-archive", "ubuntu", "24.04"):    coverPending,
		enroll(t, s.st, "old-agent"):            coverNoSoftware,
	}
	refreshVulns(t, s)
	for id, status := range want {
		r := vulnsOf(t, s, id)
		if !r.Ready || r.Status != status {
			t.Errorf("got %q (%s), want %q", r.Status, r.Reason, status)
		}
		if status != coverFull && r.Reason == "" {
			t.Errorf("%s without a reason", status)
		}
		if listed := status == coverFull || status == coverEnded; listed != (r.CVEs > 0) {
			t.Errorf("%s with %d CVEs", status, r.CVEs)
		}
		if status == coverPending && !strings.Contains(r.Reason, "404") {
			t.Errorf("the failure isn't mentioned: %s", r.Reason)
		}
	}
	var fleet struct {
		Total    int
		Coverage []vulnCoverage
	}
	getJSON(t, s, "/api/vulnerabilities", &fleet)
	n := 0
	for _, c := range fleet.Coverage {
		n += c.Endpoints
	}
	if n != len(want) || fleet.Total != 41 {
		t.Errorf("coverage lists %d endpoints and %d CVEs", n, fleet.Total)
	}
}

func TestAdvisoryRefresh(t *testing.T) {
	m := newMirror(t)
	files := map[string]string{
		"DEBIAN-CVE-2026-0001": record("DEBIAN-CVE-2026-0001", "", "Debian:12|a|introduced=0", "Debian:13|a|introduced=0"),
		"DEBIAN-CVE-2026-0002": record("DEBIAN-CVE-2026-0002", "", "Debian:12|a|introduced=0"),
		"DEBIAN-CVE-2026-0003": record("DEBIAN-CVE-2026-0003", "", "Debian:12|a|introduced=0"),
	}
	m.set(t, "Debian", files)
	s := newVulnServer(t, m)
	id := enroll(t, s.st, "one")
	saveSoftware(t, s, id, "debian", "12.1", pkg("a", "1", "a"))
	refreshVulns(t, s)
	if got := vulnsOf(t, s, id).brief(); got != "0001 unknown 1>; 0002 unknown 1>; 0003 unknown 1>" {
		t.Fatal(got)
	}

	// Unchanged: only asks for the headers.
	m.requests = nil
	refreshVulns(t, s)
	if len(m.requests) != 1 || !strings.HasPrefix(m.requests[0], "HEAD ") {
		t.Errorf("requests: %q", m.requests)
	}

	// One changed, one removed, one new.
	files["DEBIAN-CVE-2026-0001"] = record("DEBIAN-CVE-2026-0001", "", "Debian:12|a|introduced=0 fixed=2")
	delete(files, "DEBIAN-CVE-2026-0002")
	files["DEBIAN-CVE-2026-0004"] = record("DEBIAN-CVE-2026-0004", "", "Debian:12|a|introduced=0")
	m.set(t, "Debian", files)
	refreshVulns(t, s)
	const after = "0001 unknown 1>2; 0003 unknown 1>; 0004 unknown 1>"
	if got := vulnsOf(t, s, id).brief(); got != after {
		t.Fatal(got)
	}

	// A failure keeps the data and is reported.
	good := m.archives["Debian"]
	files["DEBIAN-CVE-2026-0005"] = "{broken"
	delete(files, "DEBIAN-CVE-2026-0001")
	m.set(t, "Debian", files)
	refreshVulns(t, s)
	if got := vulnsOf(t, s, id).brief(); got != after {
		t.Fatal(got)
	}
	var settings struct {
		Enabled bool
		Sources []advisorySourceView
	}
	getJSON(t, s, "/api/settings/advisories", &settings)
	i := slices.IndexFunc(settings.Sources, func(v advisorySourceView) bool { return v.Label == "Debian" })
	if v := settings.Sources[i]; !strings.Contains(v.Error, "DEBIAN-CVE-2026-0005") || v.RefreshedAt == 0 || v.DataDate == 0 || v.Endpoints != 1 {
		t.Errorf("got %+v", v)
	}
	// It isn't tried again at once, but after a while.
	m.requests = nil
	s.adv.refreshDue(context.Background(), s.vulns.wanted())
	if len(m.requests) != 0 {
		t.Errorf("retried at once: %q", m.requests)
	}
	m.archives["Debian"] = good
	if _, err := s.adv.db.Exec(`UPDATE sources SET checked_at=checked_at-3700`); err != nil {
		t.Fatal(err)
	}
	s.adv.refreshDue(context.Background(), s.vulns.wanted())
	if st, _ := sourceStates(s.adv.db); st["debian"].err != "" {
		t.Errorf("still failing: %s", st["debian"].err)
	}

	// An endpoint with another release brings in that release's data.
	other := enroll(t, s.st, "two")
	saveSoftware(t, s, other, "debian", "13.0", pkg("a", "1", "a"))
	files = map[string]string{"DEBIAN-CVE-2026-0001": record("DEBIAN-CVE-2026-0001", "", "Debian:12|a|introduced=0", "Debian:13|a|introduced=0")}
	m.set(t, "Debian", files)
	s.adv.refreshDue(context.Background(), s.vulns.wanted())
	if err := s.vulns.update(); err != nil {
		t.Fatal(err)
	}
	if got := vulnsOf(t, s, other).brief(); got != "0001 unknown 1>" {
		t.Error(got)
	}
}

func TestVulnAPI(t *testing.T) {
	m := newMirror(t)
	m.set(t, "Debian", map[string]string{
		"DEBIAN-CVE-2026-0001": record("DEBIAN-CVE-2026-0001", cvssHigh+`,"details":"<script>alert(1)</script>"`, "Debian:12|openssl|introduced=0 fixed=3"),
		"DEBIAN-CVE-2026-0002": record("DEBIAN-CVE-2026-0002", "", "Debian:12|curl|introduced=0"),
	})
	s := newVulnServer(t, m)
	a, b := enroll(t, s.st, "a"), enroll(t, s.st, "b")
	saveSoftware(t, s, a, "debian", "12.1", pkg("libssl3", "1", "openssl"), pkg("openssl", "1", "openssl"), pkg("curl", "8", "curl"))
	saveSoftware(t, s, b, "debian", "12.1", pkg("libssl3", "2", "openssl"))
	refreshVulns(t, s)

	list := func(query string) string {
		var r struct {
			Total int
			Items []vulnItem
		}
		getJSON(t, s, "/api/vulnerabilities?"+query, &r)
		out := fmt.Sprint(r.Total)
		for _, v := range r.Items {
			out += fmt.Sprintf(" %s:%s:%d", v.ID, v.Severity, v.Endpoints)
		}
		return out
	}
	one, two := " CVE-2026-0001:high:2", " CVE-2026-0002:unknown:1"
	for query, want := range map[string]string{
		"": "2" + one + two, "q=openssl": "1" + one, "q=cve-2026-0002": "1" + two, "q=nothing": "0",
		"severity=high": "1" + one, "fixable=1": "1" + one, "limit=1": "2" + one, "limit=1&offset=1": "2" + two,
	} {
		if got := list(query); got != want {
			t.Errorf("%q: got %s, want %s", query, got, want)
		}
	}

	var d struct {
		Endpoints int
		Affected  []vulnAffected
	}
	getJSON(t, s, "/api/vulnerabilities/CVE-2026-0001", &d)
	if d.Endpoints != 2 || len(d.Affected) != 2 || !slices.Equal(d.Affected[0].Packages, []string{"libssl3", "openssl"}) || d.Affected[0].Fixed != "3" ||
		d.Affected[0].URL != "https://security-tracker.debian.org/tracker/CVE-2026-0001" || d.Affected[0].Endpoints[0].Hostname != "a" {
		t.Errorf("got %+v", d)
	}
	if code := callJSON(t, s, "GET", "/api/vulnerabilities/CVE-2026-9999", nil, nil); code != http.StatusNotFound {
		t.Errorf("unknown CVE: %d", code)
	}

	// Deleting an endpoint takes it out of the results.
	if err := s.st.DeleteEndpoint(a); err != nil {
		t.Fatal(err)
	}
	if err := s.vulns.update(); err != nil {
		t.Fatal(err)
	}
	if got := list(""); got != "1 CVE-2026-0001:high:1" {
		t.Error(got)
	}
}

func TestAdvisorySetting(t *testing.T) {
	m := newMirror(t)
	s := newTestServer(t)
	var err error
	if s.adv, err = newAdvisories(Options{DataDir: t.TempDir(), AdvisoryURL: m.URL}); err != nil {
		t.Fatal(err)
	}
	s.vulns = newVulnMatcher(s.st, s.adv)
	id := enroll(t, s.st, "one")
	saveSoftware(t, s, id, "debian", "12.1", pkg("a", "1", "a"))

	// Off by default: nothing is downloaded, and nothing looks fine.
	refreshVulns(t, s)
	if r := vulnsOf(t, s, id); r.Enabled || r.Ready || len(m.requests) != 0 {
		t.Errorf("got %+v, requests %q", r, m.requests)
	}
	if code := callJSON(t, s, "POST", "/api/settings/advisories/refresh", nil, nil); code != http.StatusConflict {
		t.Errorf("refresh while off: %d", code)
	}
	if code := callJSON(t, s, "PUT", "/api/settings/advisories", map[string]any{}, nil); code != http.StatusBadRequest {
		t.Errorf("empty setting: %d", code)
	}
	callJSON(t, s, "PUT", "/api/settings/advisories", map[string]bool{"enabled": true}, nil)
	if on, _ := s.st.Setting(advisoriesSetting); on != "on" || s.adv.handle() == nil {
		t.Error("not turned on")
	}
	if r := vulnsOf(t, s, id); r.Status != coverPending {
		t.Errorf("got %+v", r)
	}
	callJSON(t, s, "PUT", "/api/settings/advisories", map[string]bool{"enabled": false}, nil)
	if on, _ := s.st.Setting(advisoriesSetting); on != "" || s.adv.handle() != nil {
		t.Error("not turned off")
	}
	if _, err := os.Stat(s.adv.path); !os.IsNotExist(err) {
		t.Errorf("the data is still there: %v", err)
	}
	if r := vulnsOf(t, s, id); r.Enabled || r.Ready {
		t.Errorf("got %+v", r)
	}
	for _, bad := range []string{"ftp://x", "nonsense"} {
		if _, err := newAdvisories(Options{AdvisoryURL: bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
