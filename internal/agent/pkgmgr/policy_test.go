package pkgmgr

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ranium/internal/proto"
)

func params(mode string, pol proto.PatchPolicy, pkgs ...string) proto.PatchParams {
	pol.Mode = mode
	return proto.PatchParams{Mode: proto.PatchSelected, Packages: pkgs, Policy: &pol}
}

func TestApplyRules(t *testing.T) {
	fresh := []proto.Update{
		{ID: "tlib", NewVersion: "2"}, {ID: "tapp", NewVersion: "2", Security: true},
		{ID: "vim", NewVersion: "3"}, {ID: "late", NewVersion: "1", Security: true}, // not in the server's job
	}
	pol := proto.PatchPolicy{Exclude: []string{"tl*"}, Hold: []proto.HoldPolicy{{Pattern: "v*"}}, Allowed: map[string]string{"vim": "2"}}
	for _, c := range []struct{ mode, ids, left string }{
		{proto.PatchAll, "late tapp", "tlib vim"},
		{proto.PatchSecurity, "late tapp", ""},
		{proto.PatchSelected, "tapp", "vim"},
	} {
		b, ids, left, err := applyRules(params(c.mode, pol, "tapp", "vim"), fresh)
		if err != nil {
			t.Fatal(err)
		}
		for i := range left {
			left[i], _, _ = strings.Cut(left[i], ":")
		}
		if strings.Join(ids, " ") != c.ids || strings.Join(left, " ") != c.left {
			t.Errorf("%s: install %v, left %v", c.mode, ids, left)
		}
		if got := strings.Join(b.all(), " "); got != "tl* tlib vim" {
			t.Errorf("%s: blocked %s", c.mode, got)
		}
	}
	if _, _, _, err := applyRules(params(proto.PatchAll, pol), []proto.Update{{ID: "--installroot=/x"}}); err == nil {
		t.Error("option-like name accepted")
	}
}

func TestAptPins(t *testing.T) {
	want := "Package: libpq5\nPin: release *\nPin-Priority: -1\n\nPackage: postgresql*\nPin: release *\nPin-Priority: -1\n\n"
	b := blocked{patterns: []string{"postgresql*"}, names: map[string]string{"libpq5": "held"}}
	if got := aptPins(b.all()); got != want {
		t.Errorf("got %q", got)
	}
	ok := "tlib:\n  Installed: 1.0\n  Candidate: (none)\n  Version table:\n     2.0 -1\nvim:\n  Installed: 1\n  Candidate: 1\n"
	if n := aptCandidate(ok); n != "" {
		t.Errorf("candidate %q", n)
	}
	if n := aptCandidate(ok + "x:\n  Installed: 1\n  Candidate: 2\n"); n != "x" {
		t.Errorf("ignored pin not noticed: %q", n)
	}
}

func TestDnfArgs(t *testing.T) {
	b := blocked{patterns: []string{"postgresql*"}, names: map[string]string{"nginx": "held"}}
	base := "-y upgrade --setopt=best=False --setopt=*.metadata_expire=-1 --exclude=nginx --exclude=postgresql*"
	for mode, want := range map[string]string{
		proto.PatchAll: base, proto.PatchSecurity: base + " --security", proto.PatchSelected: base + " vim",
	} {
		if got := strings.Join(dnfArgs(mode, []string{"vim"}, b), " "); got != want {
			t.Errorf("%s: %s", mode, got)
		}
	}
}

func TestApkTouches(t *testing.T) {
	b := blocked{patterns: []string{"postgresql*"}, names: map[string]string{"musl": "held"}}
	for out, want := range map[string]string{
		"(1/2) Upgrading zlib (1-r0 -> 2-r0)\n(2/2) Upgrading musl (1-r0 -> 1-r1)\nOK: 13 MiB": "musl",
		"(1/1) Installing postgresql16 (16-r0)":                                                "postgresql16",
		"( 1/10) Purging musl@edge (1-r0)":                                                     "musl",
		"(1/1) Upgrading musl-utils (1-r0 -> 1-r1)\nmusl":                                      "",
	} {
		if got := apkTouches(out, b); got != want {
			t.Errorf("%q: %q, want %q", out, got, want)
		}
	}
}

// fakeTools puts scripts that log their arguments in PATH and returns a
// function reading that log.
func fakeTools(t *testing.T, scripts map[string]string) func() string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	for name, body := range scripts {
		s := "#!/bin/sh\necho \"" + name + " $*\" >>" + dir + "/log\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return func() string { b, _ := os.ReadFile(filepath.Join(dir, "log")); return string(b) }
}

const fakeApk = `case "$*" in
"list --upgradable") printf 'tapp-2-r0 x86_64 {tapp} (x) [upgradable from: tapp-1-r0]\ntlib-2-r0 x86_64 {tlib} (x) [upgradable from: tlib-1-r0]\nvim-2-r0 x86_64 {vim} (x) [upgradable from: vim-1-r0]\n';;
*--simulate*tapp*) echo '(1/2) Upgrading tlib (1-r0 -> 2-r0)'; echo '(2/2) Upgrading tapp (1-r0 -> 2-r0)';;
*--simulate*) echo '(1/1) Upgrading vim (1-r0 -> 2-r0)';;
esac`

func TestApkEnforcesRules(t *testing.T) {
	pol := proto.PatchPolicy{Exclude: []string{"tlib"}}
	log := fakeTools(t, map[string]string{"apk": fakeApk})
	if err := InstallPatch(context.Background(), &Apk{}, params(proto.PatchAll, pol, "tapp", "vim"), io.Discard); err != nil {
		t.Fatal(err)
	}
	l := lines(log())
	if last := l[len(l)-1]; last != "apk upgrade --no-interactive --no-self-upgrade vim" {
		t.Errorf("ran %q", last)
	}
	if strings.Contains(log(), "apk add") {
		t.Error("apk add changes /etc/apk/world")
	}
	// Picked by hand: a failure, and nothing is installed.
	log = fakeTools(t, map[string]string{"apk": fakeApk})
	err := InstallPatch(context.Background(), &Apk{}, params(proto.PatchSelected, pol, "tapp"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "tapp") {
		t.Errorf("err = %v", err)
	}
	for _, l := range lines(log()) {
		if strings.HasPrefix(l, "apk upgrade") && !strings.Contains(l, "--simulate") {
			t.Errorf("ran %q", l)
		}
	}
}

func TestAptUsesPins(t *testing.T) {
	log := fakeTools(t, map[string]string{
		"apt":       `printf 'tlib/x 2 all [upgradable from: 1]\nvim/x-security 2 all [upgradable from: 1]\n'`,
		"apt-get":   "",
		"apt-mark":  "",
		"apt-cache": `f=${3#Dir::Etc::Preferences=}; grep -q 'Package: tlib' "$f" && printf 'tlib:\n  Installed: 1\n  Candidate: (none)\n'`,
	})
	for mode, want := range map[string]string{
		proto.PatchAll: "apt-get upgrade --with-new-pkgs", proto.PatchSecurity: "apt-get install --only-upgrade --no-remove", proto.PatchSelected: "apt-get install --only-upgrade --no-remove",
	} {
		if err := InstallPatch(context.Background(), &Apt{}, params(mode, proto.PatchPolicy{Exclude: []string{"tlib"}}, "vim"), io.Discard); err != nil {
			t.Fatal(mode, err)
		}
		l := lines(log())
		last := l[len(l)-1]
		if !strings.HasPrefix(last, want) || !strings.Contains(last, "-o Dir::Etc::Preferences=") || strings.Contains(last, "tlib") {
			t.Errorf("%s: ran %q", mode, last)
		}
		_, file, _ := strings.Cut(last, "Dir::Etc::Preferences=")
		file, _, _ = strings.Cut(file, " ")
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Errorf("%s was left behind", file)
		}
	}
	// Refreshing after the check could bring in versions nobody judged.
	if n := strings.Count(log(), "apt-get update"); n != 3 {
		t.Errorf("%d refreshes for 3 runs", n)
	}
}

func TestAptIgnoringPins(t *testing.T) {
	log := fakeTools(t, map[string]string{
		"apt":       `echo 'tlib/x 2 all [upgradable from: 1]'; echo 'vim/x 2 all [upgradable from: 1]'`,
		"apt-get":   "",
		"apt-cache": `printf 'tlib:\n  Installed: 1\n  Candidate: 2\n'`,
	})
	err := InstallPatch(context.Background(), &Apt{}, params(proto.PatchAll, proto.PatchPolicy{Exclude: []string{"tlib"}}, "vim"), io.Discard)
	if err == nil || strings.Contains(log(), "apt-get upgrade") {
		t.Errorf("err = %v, log:\n%s", err, log())
	}
}

func TestInstallPatchRefuses(t *testing.T) {
	bad := params(proto.PatchAll, proto.PatchPolicy{Exclude: []string{"x\nPin: y"}}, "vim")
	if err := InstallPatch(context.Background(), &Apk{}, bad, io.Discard); err == nil || !strings.Contains(err.Error(), "invalid package pattern") {
		t.Errorf("err = %v", err)
	}
	if err := InstallPatch(context.Background(), None{}, params(proto.PatchAll, proto.PatchPolicy{}, "vim"), io.Discard); err == nil {
		t.Error("ran without being able to enforce the rules")
	}
}
