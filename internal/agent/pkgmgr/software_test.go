package pkgmgr

import (
	"reflect"
	"testing"

	"ranium/internal/proto"
)

func checkSoftware(t *testing.T, got, want []proto.Software) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d items, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("item %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

func TestParseDpkgSoftware(t *testing.T) {
	out := "ii \tlibssl3t64\t3.0.13-0ubuntu3.1\tamd64\topenssl\t3.0.13-0ubuntu3.1\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n" +
		"ii \tlinux-image-6.8.0-31-generic\t6.8.0-31.31\tamd64\tlinux-signed\t6.8.0-31.31\tCanonical Kernel Team <kernel-team@lists.ubuntu.com>\n" +
		"hi \tbash\t5.2.21-2ubuntu4+b1\tamd64\tbash\t5.2.21-2ubuntu4\tMatthias Klose <doko@debian.org>\n" + // held, and a binary-only rebuild
		"rc \told-package\t1.0\tall\told-package\t1.0\tNobody\n" + // removed, config files left
		"un \tnever-installed\t\t\t\t\t\n" +
		"iU \thalf-done\t2.0\tall\thalf-done\t2.0\t\n" +
		"garbage\n"
	checkSoftware(t, parseDpkgSoftware(out), []proto.Software{
		{Name: "libssl3t64", Version: "3.0.13-0ubuntu3.1", Arch: "amd64", Source: "openssl", SourceVersion: "3.0.13-0ubuntu3.1", Publisher: "Ubuntu Developers "},
		{Name: "linux-image-6.8.0-31-generic", Version: "6.8.0-31.31", Arch: "amd64", Source: "linux-signed", SourceVersion: "6.8.0-31.31", Publisher: "Canonical Kernel Team "},
		{Name: "bash", Version: "5.2.21-2ubuntu4+b1", Arch: "amd64", Source: "bash", SourceVersion: "5.2.21-2ubuntu4", Publisher: "Matthias Klose "},
		{Name: "half-done", Version: "2.0", Arch: "all", Source: "half-done", SourceVersion: "2.0"},
	})
}

func TestParseRPMSoftware(t *testing.T) {
	out := "openssl-libs\t1\t3.0.7-24.el9\tx86_64\topenssl-3.0.7-24.el9.src.rpm\tRocky Enterprise Software Foundation\t(none)\n" +
		// Only perl-interpreter shows that the source package has epoch 4.
		"perl-Errno\t0\t1.30-481.el9\tx86_64\tperl-5.32.1-481.el9.src.rpm\tRocky Enterprise Software Foundation\t(none)\n" +
		"perl-interpreter\t4\t5.32.1-481.el9\tx86_64\tperl-5.32.1-481.el9.src.rpm\tRocky Enterprise Software Foundation\t(none)\n" +
		"nodejs\t1\t18.20.4-1.module+el9.4.0+22195+c221878e\tx86_64\tnodejs-18.20.4-1.module+el9.4.0+22195+c221878e.src.rpm\tRocky Enterprise Software Foundation\tnodejs:18:9040020240807131341:rhel9\n" +
		"gpg-pubkey\t(none)\t350d275d-6279464b\t(none)\t(none)\t(none)\t(none)\n" +
		"local-tool\t(none)\t1.0-1\tnoarch\t(none)\t(none)\t(none)\n" +
		"warning: something\n"
	const vendor = "Rocky Enterprise Software Foundation"
	const node = "18.20.4-1.module+el9.4.0+22195+c221878e"
	checkSoftware(t, parseRPMSoftware(out), []proto.Software{
		{Name: "openssl-libs", Version: "1:3.0.7-24.el9", Arch: "x86_64", Source: "openssl", SourceVersion: "1:3.0.7-24.el9", Publisher: vendor},
		{Name: "perl-Errno", Version: "1.30-481.el9", Arch: "x86_64", Source: "perl", SourceVersion: "4:5.32.1-481.el9", Publisher: vendor},
		{Name: "perl-interpreter", Version: "4:5.32.1-481.el9", Arch: "x86_64", Source: "perl", SourceVersion: "4:5.32.1-481.el9", Publisher: vendor},
		{Name: "nodejs", Version: "1:" + node, Arch: "x86_64", Source: "nodejs", SourceVersion: "1:" + node, Publisher: vendor, Module: "nodejs:18"},
		{Name: "local-tool", Version: "1.0-1", Arch: "noarch"},
	})
}

func TestParseApkSoftware(t *testing.T) {
	out := `WARNING: opening /etc/apk/repositories: No such file
.build-deps-20240101.120000 noarch {.build-deps} () [installed]
libcrypto3-3.3.2-r1 x86_64 {openssl} (Apache-2.0) [installed]
py3-setuptools-70.3.0-r0 noarch {py3-setuptools} (MIT) [installed]
musl-1.2.5-r1 x86_64 {musl} (MIT) [installed] [upgradable from: x]
`
	checkSoftware(t, parseApkSoftware(out), []proto.Software{
		{Name: "libcrypto3", Version: "3.3.2-r1", Arch: "x86_64", Source: "openssl", SourceVersion: "3.3.2-r1"},
		{Name: "py3-setuptools", Version: "70.3.0-r0", Arch: "noarch", Source: "py3-setuptools", SourceVersion: "70.3.0-r0"},
		{Name: "musl", Version: "1.2.5-r1", Arch: "x86_64", Source: "musl", SourceVersion: "1.2.5-r1"},
	})
}

func TestWindowsSoftware(t *testing.T) {
	checkSoftware(t, windowsSoftware([]uninstallEntry{
		{displayName: "7-Zip 24.08 (x64)", displayVersion: "24.08", publisher: "Igor Pavlov"},
		{displayName: " "}, // e.g. "Connection Manager"
		{displayName: "Notepad++", displayVersion: "8.6.9", publisher: "Notepad++ Team", view32: true},
	}), []proto.Software{
		{Name: "7-Zip 24.08 (x64)", Version: "24.08", Arch: "64-bit", Publisher: "Igor Pavlov"},
		{Name: "Notepad++", Version: "8.6.9", Arch: "32-bit", Publisher: "Notepad++ Team"},
	})
}
