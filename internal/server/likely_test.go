package server

import (
	"fmt"
	"net/http"
	"testing"

	"ranium/internal/proto"
)

func TestLikelyCVEs(t *testing.T) {
	m := newMirror(t)
	m.set(t, "AlmaLinux", map[string]string{
		"ALSA-2026:1": record("ALSA-2026:1", `"summary":"Important: openssl security update","related":["CVE-2026-0001"]`, "AlmaLinux:9|openssl-libs|introduced=0 fixed=1:3.0.7-25.el9_3"),
		"ALSA-2026:2": record("ALSA-2026:2", `"summary":"Moderate: nodejs:18 security update","related":["CVE-2026-0002"]`, "AlmaLinux:9|nodejs|introduced=0 fixed=1:18.19.0-1.module_el9.3.0"),
	})
	m.set(t, "Debian", map[string]string{
		"DEBIAN-CVE-2026-0011": record("DEBIAN-CVE-2026-0011", cvssHigh, "Debian:12|openssl|introduced=0 fixed=3.0.7-1~deb12u2"),
		"DEBIAN-CVE-2026-0012": record("DEBIAN-CVE-2026-0012", "", "Debian:12|curl|introduced=0"),
		"DEBIAN-CVE-2026-0013": record("DEBIAN-CVE-2026-0013", "", "Debian:12|curl|introduced=0 fixed=7.80.0-1"),
		"DEBIAN-CVE-2026-0014": record("DEBIAN-CVE-2026-0014", "", "Debian:12|curl|introduced=0 fixed=7.88.1-10+deb12u5"),
		"DEBIAN-CVE-2026-0015": record("DEBIAN-CVE-2026-0015", "", "Debian:12|linux|introduced=0 fixed=6.1.60-1"),
		"DEBIAN-CVE-2026-0016": record("DEBIAN-CVE-2026-0016", "", "Debian:12|apache2|introduced=0 fixed=2.4.62-1~deb12u2"),
		"DEBIAN-CVE-2026-0021": record("DEBIAN-CVE-2026-0021", "", "Debian:12|apache2|introduced=0 fixed=2.4.62-1~deb12u1"),
		"DEBIAN-CVE-2026-0022": record("DEBIAN-CVE-2026-0022", "", "Debian:12|linux|introduced=0 fixed=6.1.60-2"),
		"DEBIAN-CVE-2026-0017": record("DEBIAN-CVE-2026-0017", "", "Debian:12|firefox-esr|introduced=0 fixed=128.3.0esr-1~deb12u2"),
		"DEBIAN-CVE-2026-0018": record("DEBIAN-CVE-2026-0018", "", "Debian:12|linux|introduced=0 fixed=6.1.0-1"),
		"DEBIAN-CVE-2026-0020": record("DEBIAN-CVE-2026-0020", "", "Debian:12|pam|introduced=0 fixed=1.7.0-5"),
		"DEBIAN-CVE-2026-0019": record("DEBIAN-CVE-2026-0019", "", "Debian:12|python-urllib3|introduced=0 fixed=1.26.12-1+deb12u1"),
	})
	s := newVulnServer(t, m)
	alma, deb := enroll(t, s.st, "alma"), enroll(t, s.st, "deb")
	saveSoftware(t, s, alma, "almalinux", "9.3", rpmPkg("openssl-libs", "1:3.0.7-20.el9", "openssl", "1:3.0.7-20.el9", "AlmaLinux", ""))
	saveSoftware(t, s, deb, "debian", "12.1", pkg("libcurl4", "7.88.1-10+deb12u5", "curl"))

	for _, c := range []struct {
		name, platform, version string
		pkg                     proto.Software
		want                    string
	}{
		{"relative without the fix", "redhat", "9.3", rpmPkg("openssl-libs", "1:3.0.7-20.el9", "openssl", "1:3.0.7-20.el9", "Red Hat, Inc.", ""), "0001 high 1:3.0.7-20.el9>1:3.0.7-25.el9_3"},
		{"relative with the fix, distant one ignored", "redhat", "9.3", rpmPkg("openssl-libs", "1:3.0.7-25.el9_3", "openssl", "1:3.0.7-25.el9_3", "Red Hat, Inc.", ""), ""},
		{"same module stream", "redhat", "9.3", rpmPkg("nodejs", "1:18.19.0-0.module_el9.3.0", "", "", "Red Hat, Inc.", "nodejs:18"), "0002 medium 1:18.19.0-0.module_el9.3.0>1:18.19.0-1.module_el9.3.0"},
		{"same upstream version elsewhere", "fedora", "43", rpmPkg("libcurl", "7.88.1-99.fc43", "curl", "7.88.1-99.fc43", "Fedora Project", ""), "0012 unknown 7.88.1-99.fc43>; 0014 unknown 7.88.1-99.fc43>7.88.1-10+deb12u5"},
		{"version nobody shipped", "fedora", "43", rpmPkg("libcurl", "8.1.0-1.fc43", "curl", "8.1.0-1.fc43", "Fedora Project", ""), ""},
		{"older version nobody shipped", "fedora", "43", rpmPkg("libcurl", "7.60.0-1.fc43", "curl", "7.60.0-1.fc43", "Fedora Project", ""), ""},
		{"testing", "debian", "forky/sid", pkg("libcurl4t64", "7.88.1-9", "curl"), "0012 unknown 7.88.1-9>; 0014 unknown 7.88.1-9>7.88.1-10+deb12u5"},
		{"derivative with the fix", "linuxmint", "6", pkg("libcurl4", "7.88.1-10+deb12u5", "curl"), "0012 unknown 7.88.1-10+deb12u5>"},
		{"kernel headers", "debian", "forky/sid", pkg("linux-libc-dev", "6.1.60-0", "linux"), ""},
		{"kernel", "fedora", "43", rpmPkg("kernel-core", "6.1.60-100.fc43", "kernel", "6.1.60-100.fc43", "Fedora Project", ""), "0022 unknown 6.1.60-100.fc43>6.1.60-2"},
		{"pam, which isn't the kernel", "fedora", "43", rpmPkg("pam", "1.7.0-1.fc43", "pam", "1.7.0-1.fc43", "Fedora Project", ""), "0020 unknown 1.7.0-1.fc43>1.7.0-5"},
		{"built with the kernel", "fedora", "43", rpmPkg("perf", "6.1.60-100.fc43", "kernel", "6.1.60-100.fc43", "Fedora Project", ""), ""},
		{"kernel that hides its version", "redhat", "9.3", rpmPkg("kernel-core", "6.1.0-100.el9", "kernel", "6.1.0-100.el9", "Red Hat, Inc.", ""), ""},
		{"alpine kernel", "alpine", "edge", pkg("linux-lts", "6.1.60-r0", "linux-lts"), "0022 unknown 6.1.60-r0>6.1.60-2"},
		{"apache", "fedora", "43", rpmPkg("httpd-core", "2.4.62-1.fc43", "httpd", "2.4.62-1.fc43", "Fedora Project", ""), "0016 unknown 2.4.62-1.fc43>2.4.62-1~deb12u2"},
		{"esr", "fedora", "43", rpmPkg("firefox", "128.3.0-1.fc43", "firefox", "128.3.0-1.fc43", "Fedora Project", ""), "0017 unknown 128.3.0-1.fc43>128.3.0esr-1~deb12u2"},
		{"python module", "alpine", "edge", pkg("py3-urllib3", "1.26.12-r1", "py3-urllib3"), "0019 unknown 1.26.12-r1>1.26.12-1+deb12u1"},
		{"windows", "windows", "10.0.26100", proto.Software{Name: "curl", Version: "7.88.1"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := enroll(t, s.st, c.name)
			saveSoftware(t, s, id, c.platform, c.version, c.pkg)
			refreshVulns(t, s)
			var r struct {
				endpointVulnReply
				Likely int
				Kernel kernelSummary
			}
			getJSON(t, s, "/api/endpoints/"+id+"/vulnerabilities?kernel=1", &r)
			if got := r.brief(); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
			if r.Status != coverNone || r.CVEs != 0 || r.Fixable != 0 || r.Likely+r.Kernel.CVEs != len(r.Items) {
				t.Errorf("status %s, %d confirmed, %d fixable, %d likely", r.Status, r.CVEs, r.Fixable, r.Likely)
			}
			for _, v := range r.Items {
				if v.Affected[0].Likely == "" {
					t.Errorf("%s isn't marked", v.ID)
				}
			}
			if err := s.st.DeleteEndpoint(id); err != nil {
				t.Fatal(err)
			}
		})
	}

	// A covered endpoint's results don't change, and the two are counted apart.
	rhel := enroll(t, s.st, "rhel")
	old := rpmPkg("openssl-libs", "1:3.0.7-20.el9", "openssl", "1:3.0.7-20.el9", "Red Hat, Inc.", "")
	saveSoftware(t, s, rhel, "redhat", "9.3", old)
	list := func(query string) (out string) {
		var r struct{ Items []vulnItem }
		getJSON(t, s, "/api/vulnerabilities?q=CVE-2026-0001&"+query, &r)
		for _, v := range r.Items {
			out += fmt.Sprintf("%d+%d %v", v.Endpoints, v.Likely, v.Fixable)
		}
		return out
	}
	refreshVulns(t, s)
	if r := vulnsOf(t, s, alma); r.CVEs != 1 || r.Items[0].Affected[0].Likely != "" {
		t.Errorf("covered endpoint: %+v", r)
	}
	if got := list("certainty=confirmed"); got != "1+1 true" {
		t.Error(got)
	}
	var d struct {
		Endpoints, Likely int
		Affected          []vulnAffected
	}
	getJSON(t, s, "/api/vulnerabilities/CVE-2026-0001", &d)
	if d.Endpoints != 1 || d.Likely != 1 || len(d.Affected) != 2 || d.Affected[0].Likely || !d.Affected[1].Likely || d.Affected[1].Endpoints[0].Hostname != "rhel" {
		t.Errorf("got %+v", d)
	}

	// Patching the covered endpoint says nothing about the other one.
	saveSoftware(t, s, alma, "almalinux", "9.3", rpmPkg("openssl-libs", "1:3.0.7-25.el9_3", "openssl", "1:3.0.7-25.el9_3", "AlmaLinux", ""))
	refreshVulns(t, s)
	if a, b, c := list(""), list("certainty=likely"), list("certainty=confirmed"); a != "0+1 false" || b != a || c != "" {
		t.Errorf("got %q, %q, %q", a, b, c)
	}

	// Turned off, only confirmed ones are left, also after a restart.
	if code := callJSON(t, s, "PUT", "/api/settings/advisories", map[string]bool{"likely": false}, nil); code != http.StatusOK {
		t.Fatalf("turning it off: %d", code)
	}
	if s.adv.handle() == nil {
		t.Error("CVE matching was turned off too")
	}
	if r := vulnsOf(t, s, rhel); len(r.Items) != 0 || list("") != "" {
		t.Errorf("still listed: %+v", r)
	}
	s.vulns.noLikely.Store(false)
	if err := s.openAdvisories(); err != nil || !s.vulns.noLikely.Load() {
		t.Errorf("not remembered: %v", err)
	}
	callJSON(t, s, "PUT", "/api/settings/advisories", map[string]bool{"likely": true}, nil)
	if got := list(""); got != "0+1 false" {
		t.Errorf("turned on again: %q", got)
	}
}

func TestLikelyKernelSummary(t *testing.T) {
	m := newMirror(t)
	m.set(t, "AlmaLinux", map[string]string{
		"ALSA-2026:1": record("ALSA-2026:1", `"summary":"Important: kernel security update","related":["CVE-2026-0001","CVE-2026-0002"]`,
			"AlmaLinux:9|kernel-core|introduced=0 fixed=5.14.0-570.el9_6", "AlmaLinux:9|perf|introduced=0 fixed=5.14.0-570.el9_6"),
		"ALSA-2026:2": record("ALSA-2026:2", `"summary":"Moderate: sudo security update","related":["CVE-2026-0003"]`, "AlmaLinux:9|sudo|introduced=0 fixed=1.9.5p2-10.el9_6"),
	})
	s := newVulnServer(t, m)
	kernel := func(name, vendor string) proto.Software {
		return rpmPkg(name, "5.14.0-427.el9_4", "kernel", "5.14.0-427.el9_4", vendor, "")
	}
	alma, rhel := enroll(t, s.st, "alma"), enroll(t, s.st, "rhel")
	saveSoftware(t, s, alma, "almalinux", "9.6", rpmPkg("bash", "5", "bash", "5", "AlmaLinux", ""))
	saveSoftware(t, s, rhel, "redhat", "9.6", kernel("kernel-core", "Red Hat, Inc."), kernel("perf", "Red Hat, Inc."), rpmPkg("sudo", "1.9.5p2-9.el9", "sudo", "1.9.5p2-9.el9", "Red Hat, Inc.", ""))
	refreshVulns(t, s)

	type reply struct {
		Total, CVEs int
		Likely      any // a number for endpoints
		Groups      []packageGroup
		Counts      map[string]int
		Kernel      kernelSummary
		Items       []struct{ ID string }
	}
	get := func(path string) (r reply) {
		getJSON(t, s, path, &r)
		return r
	}
	for _, path := range []string{"/api/vulnerabilities?", "/api/endpoints/" + rhel + "/vulnerabilities?"} {
		if r := get(path); r.Total != 1 || r.Items[0].ID != "CVE-2026-0003" || r.Kernel.CVEs != 2 || r.Kernel.Listed || r.Counts["high"] != 0 || r.Counts["medium"] != 1 {
			t.Errorf("%s: got %+v", path, r)
		}
		if r := get(path + "kernel=1"); r.Total != 3 || !r.Kernel.Listed {
			t.Errorf("%s, shown: got %+v", path, r)
		}
		if r := get(path + "q=CVE-2026-0001"); r.Total != 1 {
			t.Errorf("%s, searched: got %+v", path, r)
		}
	}
	r := get("/api/endpoints/" + rhel + "/vulnerabilities")
	if r.Likely != 1.0 || r.CVEs != 0 || r.Kernel.Counts["high"] != 2 || fmt.Sprint(r.Kernel.Versions, r.Kernel.Likely) != "[5.14.0-427.el9_4] [AlmaLinux 9]" {
		t.Errorf("got %+v", r)
	}
	if r := get("/api/vulnerabilities"); r.Kernel.Endpoints != 1 {
		t.Errorf("got %+v", r.Kernel)
	}

	// By package, the kernel is one line like any other.
	for _, path := range []string{"/api/vulnerabilities?", "/api/endpoints/" + rhel + "/vulnerabilities?"} {
		g := get(path + "group=1")
		if g.Total != 2 || len(g.Items) != 0 || g.Groups[0].Package != "kernel" || g.Groups[0].CVEs != 2 || g.Groups[0].Counts["high"] != 2 || g.Groups[1].Package != "sudo" {
			t.Errorf("%s: got %+v", path, g)
		}
		if r := get(path + "group=1&package=kernel"); r.Total != 2 || r.Groups != nil || len(r.Items) != 2 {
			t.Errorf("%s, one package: got %+v", path, r)
		}
	}
	if g := get("/api/vulnerabilities?group=1").Groups[0]; g.Endpoints != 0 || g.Likely != 1 || g.Fixable != 0 {
		t.Errorf("got %+v", g)
	}
	if g := get("/api/vulnerabilities?group=1&severity=medium"); g.Total != 1 || g.Groups[0].Package != "sudo" {
		t.Errorf("filtered: got %+v", g)
	}
	if g := get("/api/vulnerabilities?group=1&certainty=confirmed"); g.Total != 0 {
		t.Errorf("confirmed: got %+v", g)
	}

	// Confirmed on a covered endpoint, they are listed.
	saveSoftware(t, s, alma, "almalinux", "9.6", kernel("kernel-core", "AlmaLinux"))
	refreshVulns(t, s)
	if r := get("/api/vulnerabilities"); r.Total != 3 || r.Kernel.CVEs != 0 {
		t.Errorf("confirmed: got %+v", r)
	}
	if g := get("/api/vulnerabilities?group=1").Groups[0]; g.Endpoints != 1 || g.Likely != 1 || g.Fixable != 2 {
		t.Errorf("confirmed: got %+v", g)
	}
	if r := get("/api/endpoints/" + alma + "/vulnerabilities"); r.CVEs != 2 || r.Total != 2 || r.Kernel.CVEs != 0 {
		t.Errorf("covered endpoint: got %+v", r)
	}
}

func TestFirstBuild(t *testing.T) {
	for kind, versions := range map[string]map[string]bool{
		proto.SoftwareDeb: {
			"6.12.48-1": true, "2.4.62-1~deb12u1": true, "15.5-0+deb12u1": true, "3.0.13-0ubuntu1": true, "16.4-0ubuntu0.24.04.1": true,
			"7.88.1-10+deb12u5": false, "3.0.11-1+deb12u1": false, "2.4.62-1~deb12u2": false, "3.0.13-0ubuntu3.5": false,
			"1.0-0ubuntu0.1": false, "16.4-0ubuntu0.24.04.2": false, "1.0-2": false, "1.0-11": false, "1.0": false,
		},
		proto.SoftwareAPK: {"3.3.3-r0": true, "3.3.3-r1": false, "3.3.3-r10": false},
		proto.SoftwareRPM: {"128.3.0-1.el9_4": true, "0:1.0-1.el9": true, "1.0-1.el9_4.alma.1": true, "1:3.0.7-25.el9_3": false, "1.0-1.el9_4.1": false, "1.0-11.el9": false},
	} {
		for v, want := range versions {
			if got := firstBuild[kind].MatchString(v); got != want {
				t.Errorf("%s %s: got %v", kind, v, got)
			}
		}
	}
}
