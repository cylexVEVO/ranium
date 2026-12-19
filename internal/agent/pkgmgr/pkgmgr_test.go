package pkgmgr

import "testing"

func TestParseAptUpgradable(t *testing.T) {
	out := `Listing...
WARNING: apt does not have a stable CLI interface. Use with caution in scripts.
openssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
vim-tiny/noble-updates 2:9.1.0016-1ubuntu7.3 amd64 [upgradable from: 2:9.1.0016-1ubuntu7.2]
`
	ups := parseAptUpgradable(out)
	if len(ups) != 2 {
		t.Fatalf("got %d updates", len(ups))
	}
	if u := ups[0]; u.Name != "openssl" || u.NewVersion != "3.0.13-0ubuntu3.4" || u.CurrentVersion != "3.0.13-0ubuntu3.1" || !u.Security || u.Arch != "amd64" {
		t.Errorf("bad openssl: %+v", u)
	}
	if ups[1].Security {
		t.Errorf("vim-tiny should not be security")
	}
}

func TestParseApkUpgradable(t *testing.T) {
	out := `musl-1.2.5-r1 x86_64 {musl} (MIT) [upgradable from: musl-1.2.5-r0]
py3-setuptools-70.3.0-r0 noarch {py3-setuptools} (MIT) [upgradable from: py3-setuptools-70.2.0-r1]
`
	ups := parseApkUpgradable(out)
	if len(ups) != 2 {
		t.Fatalf("got %d", len(ups))
	}
	if u := ups[1]; u.Name != "py3-setuptools" || u.NewVersion != "70.3.0-r0" || u.CurrentVersion != "70.2.0-r1" {
		t.Errorf("bad: %+v", u)
	}
}

func TestDnf(t *testing.T) {
	ups := parseDnfRepoquery("openssl-libs|1:3.1.4-4.fc39|x86_64|updates\n\nkernel|6.8.9-100.fc39|x86_64|updates\nkernel|6.8.9-100.fc39|x86_64|updates\n")
	if len(ups) != 2 || ups[0].NewVersion != "1:3.1.4-4.fc39" {
		t.Fatalf("repoquery: %+v", ups)
	}
	dnf4 := `FEDORA-2024-1a2b3c Moderate/Sec.  openssl-libs-1:3.1.4-4.fc39.x86_64
FEDORA-2024-ffff00 Important/Sec. kernel-6.8.9-100.fc39.x86_64`
	dnf5 := `Name               Type     Severity                         Package              Issued
FEDORA-2024-1a2b3c security Critical openssl-libs-1:3.1.4-4.fc39.x86_64 2024-05-01 01:02:03`
	m := parseDnfUpdateinfo(dnf4)
	if m["openssl-libs"] != "moderate" || m["kernel"] != "important" {
		t.Errorf("dnf4: %v", m)
	}
	m = parseDnfUpdateinfo(dnf5)
	if m["openssl-libs"] != "critical" || len(m) != 1 {
		t.Errorf("dnf5: %v", m)
	}
}

func TestCheckNames(t *testing.T) {
	if checkNames([]string{"openssl", "libc6:amd64", "g++"}) != nil {
		t.Error("valid names rejected")
	}
	for _, bad := range []string{"-oAPT::x", "a b", "x;rm", ""} {
		if checkNames([]string{bad}) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestConvertWU(t *testing.T) {
	ups := convertWU([]wuUpdate{{ID: "x", Title: "2024-05 Cumulative Update", KB: "5037771", Severity: "Critical", Categories: []string{"Security Updates"}}, {ID: "y", Title: "Defender defs", Categories: []string{"Definition Updates"}}})
	if ups[0].Name != "KB5037771" || !ups[0].Security || ups[0].Severity != "critical" || ups[1].Security {
		t.Errorf("%+v", ups)
	}
}
