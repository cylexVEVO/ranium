package vercmp

import (
	"os/exec"
	"strings"
	"testing"
)

func sign(n int) int { return min(max(n, -1), 1) }

// check runs "a < b", "a = b" and "a > b" lines, in both directions.
func check(t *testing.T, compare func(a, b string) int, cases string) {
	t.Helper()
	for line := range strings.Lines(cases) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		want := map[string]int{"<": -1, "=": 0, ">": 1}[f[1]]
		if got := sign(compare(f[0], f[2])); got != want {
			t.Errorf("%s %s %s: got %d", f[0], f[1], f[2], got)
		}
		if got := sign(compare(f[2], f[0])); got != -want {
			t.Errorf("%s %s %s, reversed: got %d", f[0], f[1], f[2], got)
		}
	}
}

// From Debian Policy 5.6.12, deb-version(7), and versions seen in the wild.
const debCases = `
	1.0 = 1.0
	1.0 < 1.1
	1.9 < 1.10
	1:0.1 > 9.9
	0:1.0 = 1.0
	2:1.0 > 1:9
	10:1 > 9:1
	~~ < ~~a
	~~a < ~
	~ < a
	1.0~beta1~svn1245 < 1.0~beta1
	1.0~beta1 < 1.0
	1.0 < 1.0a
	1.0a < 1.0+
	1.0+ > 1.0-1
	1.0a < 1.0b
	1.0Z < 1.0a
	1.0 = 1.00
	1.01 = 1.1
	1.0 = 1.0-0
	1.0-1 < 1.0-1.1
	1.0-1 < 1.0-1+b1
	1.0-1+deb12u1 < 1.0-1+deb12u2
	1.0-1~deb12u1 < 1.0-1
	1.0-1~bpo12+1 < 1.0-1
	1.0-1-1 > 1.0-1
	1.2-3-4 > 1.2-3-3
	3.0.13-0ubuntu3 < 3.0.13-0ubuntu3.1
	3.0.13-0ubuntu3.4 < 3.0.13-0ubuntu3.10
	3.0.2-0ubuntu1 < 3.0.2-0ubuntu1.1~esm1
	3.0.2-0ubuntu1.1~esm1 < 3.0.2-0ubuntu1.1
	2.12.7+dfsg-3 < 2.12.7+dfsg-3+deb12u1
	99999999999999999999999 < 100000000000000000000000
	6.1.90-1 < 6.1.119-1
	1.1.1n-0+deb11u5 > 1.1.1n-0+deb11u4
	a < b
	0-a < 0-b
`

func TestDeb(t *testing.T) { check(t, Deb, debCases) }

// dpkg itself has the last word, where it is available.
func TestDebAgainstDpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg is not installed")
	}
	for line := range strings.Lines(debCases) {
		f := strings.Fields(line)
		if len(f) == 0 || !digit(f[0][0]) || !digit(f[2][0]) {
			continue // dpkg warns about versions that don't start with a digit
		}
		op := map[string]string{"<": "lt", "=": "eq", ">": "gt"}[f[1]]
		if err := exec.Command("dpkg", "--compare-versions", f[0], op, f[2]).Run(); err != nil {
			t.Errorf("dpkg disagrees with %s", strings.TrimSpace(line))
		}
	}
}

// The rules in rpm-version(7), with the cases rpm tests itself with.
func TestRPM(t *testing.T) {
	check(t, RPM, `
	1.0 = 1.0
	1.0 < 2.0
	2.0 < 2.0.1
	2.0.1a > 2.0.1
	5.5p1 < 5.5p2
	5.5p1 < 5.5p10
	10xyz < 10.1xyz
	xyz10 < xyz10.1
	xyz.4 < 8
	xyz.4 < 2
	5.5p2 < 5.6p1
	5.6p1 < 6.5p1
	6.0.rc1 > 6.0
	10b2 > 10a1
	1.0a < 1.0aa
	10.0001 = 10.1
	10.0001 < 10.0039
	4.999.9 < 5.0
	20101121 < 20101122
	2_0 = 2.0
	a+ = a_
	+a = _a
	+_ = _+
	abc123 = abc.000123
	1.0 = 1+.+0
	0 < 0.0
	1.xyz < 1.0
	1.xyz > 1
	1.0~rc1 < 1.0
	1.0~rc1 < 1.0~rc2
	1.0~rc1~git123 < 1.0~rc1
	1.0^ > 1.0
	1.0^git1 > 1.0
	1.0^git1 < 1.0^git2
	1.0^git1 < 1.01
	1.0^20160101 < 1.0.1
	1.0^20160102 > 1.0^20160101^git1
	1.0~rc1^git1 > 1.0~rc1
	1.0^git1 > 1.0^git1~pre
	2.0~beta1 < 2.0~rc1
	5:3.0-1 > 6.0-1
	5:3.0-1 < 5:3.1-1
	0:1.0-1 = 1.0-1
	1.0-5 > 1.0
	1.0-5 < 1.0.1
	99999999999999999999999 < 100000000000000000000000
	3.0.7-24.el9 < 3.0.7-25.el9_3
	3.0.7-25.el9_3 < 3.0.7-27.el9
	1:3.0.7-24.el9 > 3.2.2-6.el9
	4.18.0-553.el8 < 4.18.0-553.5.1.el8_10
	1:18.20.4-1.module+el9.4.0+22195+c221878e < 1:18.20.5-1.module+el9.5.0+1+aaaa
	`)
}

// The rules in apk-package(5), and cases from apk-tools' own tests.
func TestAPK(t *testing.T) {
	check(t, APK, `
	1.0 = 1.0
	2.34 > 0.1.0_alpha
	23_p > 4_beta
	1.0 < 1.0b
	0.1.0_alpha < 0.1.3_alpha
	0.1.0_alpha2 > 0.1.0_alpha
	1.0.4-r3 < 1.0.4-r4
	1.0.4-r4 < 1.6
	1.0.4-r9 < 1.0.4-r10
	1.0.2 > 0.7-r1
	1.1 > 1.1_alpha1
	1.2.1 > 1.2
	1.3_alpha2 < 1.3_alpha3
	1.0_alpha < 1.0_beta
	1.0_beta < 1.0_pre
	1.0_pre < 1.0_rc
	1.0_rc < 1.0
	1.0 < 1.0_cvs
	1.0_cvs < 1.0_svn
	1.0_svn < 1.0_git
	1.0_git < 1.0_hg
	1.0_hg < 1.0_p
	1.0_p1 < 1.0_p2
	1.0_p9 < 1.0_p10
	1.0_rc1_p1 > 1.0_rc1
	1.0_rc1_alpha < 1.0_rc1
	1.0a < 1.0b
	1.1.1w-r0 > 1.1.1v-r2
	1.0-r0 > 1.0
	1.0_p1-r0 > 1.0-r5
	1.9 < 1.10
	1.09 < 1.1
	1.010 < 1.09
	1.01 < 1.1
	01 = 1
	1.0.0 > 1.0
	3.3.2-r1 > 3.3.2-r0
	20240705-r0 > 20230506-r0
	1.2.5~abc < 1.2.5~abd
	1.2.5~abc-r1 > 1.2.5~abc-r0
	5.0.7-r1 > 5.0.7-r0
	99999999999999999999999 < 100000000000000000000000
	`)
}

func TestUpstream(t *testing.T) {
	for v, want := range map[string]string{
		"1:3.0.7-25.el9_3":                "3.0.7",
		"3.0.13-0ubuntu3.5":               "3.0.13",
		"3.3.3-r0":                        "3.3.3",
		"2.1.0+ds1-3":                     "2.1.0",
		"1:1.2.13.dfsg-1":                 "1.2.13",
		"1:1.3.dfsg+really1.3.1-1ubuntu1": "1.3.1",
		"9.6p1":                           "9.6p1",
		"9.6_p1-r2":                       "9.6p1",
		"128.3.0esr-1~deb12u1":            "128.3.0",
		"":                                "",
	} {
		if got := Upstream(v); got != want {
			t.Errorf("%s: got %s, want %s", v, got, want)
		}
	}
}
