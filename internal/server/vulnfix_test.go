package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ranium/internal/proto"
)

func TestPlanFix(t *testing.T) {
	m := newMirror(t)
	m.set(t, "Debian", map[string]string{
		"DEBIAN-CVE-2026-0001": record("DEBIAN-CVE-2026-0001", "", "Debian:12|openssl|introduced=0 fixed=3.0-2", "Debian:12|curl|introduced=0"),
		"DEBIAN-CVE-2026-0004": record("DEBIAN-CVE-2026-0004", "", "Debian:12|linux|introduced=0 fixed=6.1.60-1"),
	})
	m.set(t, "Ubuntu", map[string]string{
		"UBUNTU-CVE-2026-0002": record("UBUNTU-CVE-2026-0002", "", "Ubuntu:Pro:24.04:LTS|zlib|introduced=0 fixed=1.3-1+esm1"),
		"UBUNTU-CVE-2026-0003": record("UBUNTU-CVE-2026-0003", "", "Ubuntu:24.04:LTS|linux|introduced=0 fixed=6.8.0-40.40"),
	})
	m.set(t, "AlmaLinux", map[string]string{
		"ALSA-2026:1": record("ALSA-2026:1", `"summary":"Important: x","related":["CVE-2026-0005"]`, "AlmaLinux:9|openssl-libs|introduced=0 fixed=1:3.0.7-25.el9"),
	})
	s := newVulnServer(t, m)
	up := func(id, from, to string) proto.Update {
		return proto.Update{ID: id, Name: id, CurrentVersion: from, NewVersion: to}
	}
	names := map[string]string{}
	add := func(name, platform, version string, ups []proto.Update, sw ...proto.Software) {
		id := addEndpoint(t, s, name, ups...)
		names[id] = name
		saveSoftware(t, s, id, platform, version, sw...)
	}
	ssl := func(v string) proto.Software { return pkg("libssl3", v, "openssl") }
	unrelated := up("vim", "1", "2")
	add("a-fix", "debian", "12.1", []proto.Update{up("libssl3", "3.0-1", "3.0-2"), unrelated}, ssl("3.0-1"), pkg("vim", "1", "vim"))
	add("b-rebuilt", "debian", "12.1", []proto.Update{up("libssl3", "3.0-1+b1", "3.0-1+b2")}, proto.Software{Name: "libssl3", Version: "3.0-1+b1", Source: "openssl", SourceVersion: "3.0-1"})
	add("c-none", "debian", "12.1", []proto.Update{unrelated}, ssl("3.0-1"))
	add("d-partly", "debian", "12.1", []proto.Update{up("libssl3", "3.0-1", "3.0-3")}, ssl("3.0-1"), pkg("curl", "8", "curl"))
	add("e-own-numbering", "debian", "12.1", []proto.Update{up("openssl-tool", "1", "2")}, proto.Software{Name: "openssl-tool", Version: "1", Source: "openssl", SourceVersion: "3.0-1"})
	unscanned := enroll(t, s.st, "f-unscanned")
	names[unscanned] = "f-unscanned"
	saveSoftware(t, s, unscanned, "debian", "12.1", ssl("3.0-1"))
	add("g-fixed", "debian", "12.1", []proto.Update{up("libssl3", "3.0-2", "3.0-3")}, ssl("3.0-2"))

	add("h-likely", "debian", "forky/sid", []proto.Update{up("libssl3", "3.0-1", "3.0-2")}, ssl("3.0-1"))

	add("p-pro", "ubuntu", "24.04", nil, pkg("zlib1g", "1.3-1", "zlib"))
	add("q-attached", "ubuntu", "24.04", []proto.Update{up("zlib1g", "1.3-1", "1.3-1+esm1")}, pkg("zlib1g", "1.3-1", "zlib"))

	kernel := func(abi string) proto.Software {
		v := "6.8.0-" + abi + "." + abi
		return proto.Software{Name: "linux-image-6.8.0-" + abi + "-generic", Version: v, Source: "linux-signed", SourceVersion: v}
	}
	meta := func(name, src string) proto.Software { return pkg(name, "6.8.0-31.31", src) }
	add("k-old", "ubuntu", "24.04", []proto.Update{up("linux-image-generic", "6.8.0-31.31", "6.8.0.40.42"), up("linux-image-aws", "6.8.0-31.31", "6.8.0-99.99")},
		kernel("31"), meta("linux-image-generic", "linux-meta"), meta("linux-image-aws", "linux-meta-aws"))
	add("l-too-old", "ubuntu", "24.04", []proto.Update{up("linux-image-generic", "6.8.0-31.31", "6.8.0-39.39")}, kernel("31"), meta("linux-image-generic", "linux-meta"))
	add("m-leftover", "ubuntu", "24.04", []proto.Update{up("linux-image-generic", "6.8.0-40.40", "6.8.0-41.41")}, kernel("31"), kernel("40"), pkg("linux-image-generic", "6.8.0-40.40", "linux-meta"))
	signed := func(name, v string) proto.Software {
		return proto.Software{Name: name, Version: v, Source: "linux-signed-amd64", SourceVersion: strings.Replace(v, "-", "+", 1)}
	}
	add("n-debian", "debian", "12.1", []proto.Update{up("linux-image-amd64", "6.1.55-1", "6.1.60-1")},
		signed("linux-image-6.1.0-12-amd64", "6.1.50-1"), signed("linux-image-6.1.0-13-amd64", "6.1.55-1"), signed("linux-image-amd64", "6.1.55-1"))

	add("r-alma", "almalinux", "9.3", []proto.Update{up("openssl-libs", "3.0.7-20.el9", "1:3.0.7-25.el9")}, rpmPkg("openssl-libs", "1:3.0.7-20.el9", "openssl", "1:3.0.7-20.el9", "AlmaLinux", ""))
	add("s-alma-older", "almalinux", "9.3", []proto.Update{up("openssl-libs", "3.0.7-20.el9", "1:3.0.7-24.el9")}, rpmPkg("openssl-libs", "1:3.0.7-20.el9", "openssl", "1:3.0.7-20.el9", "AlmaLinux", ""))
	refreshVulns(t, s)

	for cve, want := range map[string]string{
		"0001": "libssl3,openssl-tool on a-fix,d-partly,e-own-numbering; b-rebuilt: " + leftOlder + "; c-none: " + leftNoUpdate + "; d-partly: " + leftNoFix + "; f-unscanned: " + leftNoScan + "; h-likely: " + leftLikely,
		"0002": "zlib1g on q-attached; p-pro: " + leftPro,
		"0003": "linux-image-generic on k-old; l-too-old: " + leftOlder + "; m-leftover: " + leftInstalled,
		"0004": "linux-image-amd64 on n-debian",
		"0005": "openssl-libs on r-alma; s-alma-older: " + leftOlder,
	} {
		var d struct{ Fix vulnFix }
		getJSON(t, s, "/api/vulnerabilities/CVE-2026-"+cve, &d)
		var hosts, left []string
		for _, id := range d.Fix.Endpoints {
			hosts = append(hosts, names[id])
		}
		for _, l := range d.Fix.Left {
			for _, e := range l.Endpoints {
				left = append(left, names[e.ID]+": "+l.Reason)
			}
		}
		slices.Sort(hosts)
		slices.Sort(left)
		got := fmt.Sprintf("%s on %s", strings.Join(d.Fix.Packages, ","), strings.Join(hosts, ","))
		if len(left) > 0 {
			got += "; " + strings.Join(left, "; ")
		}
		if got != want {
			t.Errorf("%s:\ngot  %s\nwant %s", cve, got, want)
		}
	}

	// Deploying the plan installs just those updates.
	var d struct{ Fix vulnFix }
	getJSON(t, s, "/api/vulnerabilities/CVE-2026-0001", &d)
	var started struct{ Action Action }
	callJSON(t, s, "POST", "/api/actions", map[string]any{"kind": "patch", "endpoint_ids": d.Fix.Endpoints,
		"params": map[string]any{"mode": "selected", "packages": d.Fix.Packages, "reboot": "if_required"}}, &started)
	jobs, err := s.st.Jobs(started.Action.ID, "", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, j := range jobs {
		var p proto.PatchParams
		if err := json.Unmarshal([]byte(j.Params), &p); err != nil {
			t.Fatal(err)
		}
		got = append(got, names[j.EndpointID]+":"+strings.Join(p.Packages, ","))
	}
	slices.Sort(got)
	if want := "a-fix:libssl3 d-partly:libssl3 e-own-numbering:openssl-tool"; strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}
