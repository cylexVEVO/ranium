package pkgmgr

import (
	"context"
	"fmt"
	"io"
	"strings"
	"unicode"

	"ranium/internal/proto"
)

// Dnf manages Fedora / RHEL / Rocky / Alma systems (dnf4 and dnf5).
type Dnf struct{ bin string }

func (d *Dnf) Name() string { return "dnf" }

func (d *Dnf) cmd() string {
	if d.bin == "" {
		return "dnf"
	}
	return d.bin
}

func (d *Dnf) Scan(ctx context.Context, log io.Writer) ([]proto.Update, error) {
	if err := run(ctx, log, cLocale, d.cmd(), "-q", "makecache"); err != nil {
		fmt.Fprintln(log, "warning: metadata refresh failed, using cached metadata")
	}
	// %{evr} omits a zero epoch; the trailing \n is needed by dnf5 and harmless on dnf4.
	out, code, err := output(ctx, cLocale, d.cmd(), "-q", "repoquery", "--upgrades", "--latest-limit=1",
		"--qf", `%{name}|%{evr}|%{arch}|%{repoid}\n`)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("dnf repoquery exited with code %d", code)
	}
	ups := parseDnfRepoquery(out)
	if len(ups) == 0 {
		return ups, nil
	}

	// Current versions.
	names := make([]string, 0, len(ups))
	for _, u := range ups {
		names = append(names, u.Name)
	}
	cur := map[string]string{}
	if out, _, err := output(ctx, cLocale, "rpm", append([]string{"-q", "--qf", `%{NAME}|%{VERSION}-%{RELEASE}\n`}, names...)...); err == nil {
		for _, l := range lines(out) {
			if n, v, ok := strings.Cut(l, "|"); ok {
				cur[n] = v // multi-version packages (kernel) keep the last, i.e. newest
			}
		}
	}

	// Security advisories (best effort; repos without updateinfo just yield nothing).
	sev := map[string]string{}
	if out, code, err := output(ctx, cLocale, d.cmd(), "-q", "updateinfo", "list", "--security"); err == nil && code == 0 {
		sev = parseDnfUpdateinfo(out)
	}
	for i := range ups {
		ups[i].CurrentVersion = cur[ups[i].Name]
		if s, ok := sev[ups[i].Name]; ok {
			ups[i].Security = true
			ups[i].Severity = s
		}
	}
	return ups, nil
}

func parseDnfRepoquery(out string) []proto.Update {
	seen := map[string]bool{}
	var ups []proto.Update
	for _, l := range lines(out) {
		f := strings.Split(l, "|")
		if len(f) != 4 || seen[f[0]+"."+f[2]] {
			continue
		}
		seen[f[0]+"."+f[2]] = true
		ups = append(ups, proto.Update{ID: f[0], Name: f[0], NewVersion: f[1], Arch: f[2], Repo: f[3], Severity: "unspecified"})
	}
	return ups
}

// parseDnfUpdateinfo maps package name -> severity from `dnf updateinfo list --security`.
// dnf4:  FEDORA-2024-1a2b3c Moderate/Sec.  openssl-libs-1:3.1.4-3.fc39.x86_64
// dnf5:  FEDORA-2024-1a2b3c security Moderate openssl-libs-1:3.1.4-3.fc39.x86_64 2024-05-01 01:02:03
func parseDnfUpdateinfo(out string) map[string]string {
	res := map[string]string{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		severity := "unspecified"
		for _, tok := range f[1:] {
			t := strings.ToLower(strings.TrimSuffix(tok, "/Sec."))
			switch t {
			case "critical", "important", "moderate", "low":
				severity = t
			}
		}
		for _, tok := range f[1:] {
			if n := nevraName(tok); n != "" {
				if prev, ok := res[n]; !ok || severityRank(severity) > severityRank(prev) {
					res[n] = severity
				}
				break
			}
		}
	}
	return res
}

// nevraName extracts the package name from name-[epoch:]version-release.arch.
func nevraName(s string) string {
	dot := strings.LastIndex(s, ".")
	if dot < 0 {
		return ""
	}
	s = s[:dot]
	rel := strings.LastIndex(s, "-")
	if rel < 0 {
		return ""
	}
	ver := strings.LastIndex(s[:rel], "-")
	if ver <= 0 || ver+1 >= len(s) || !unicode.IsDigit(rune(s[ver+1])) {
		return ""
	}
	return s[:ver]
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "important":
		return 3
	case "moderate":
		return 2
	case "low":
		return 1
	}
	return 0
}

func (d *Dnf) Install(ctx context.Context, mode string, ids []string, log io.Writer) error {
	switch mode {
	case proto.PatchAll:
		return run(ctx, log, cLocale, d.cmd(), "-y", "upgrade", "--refresh")
	case proto.PatchSecurity:
		return run(ctx, log, cLocale, d.cmd(), "-y", "upgrade", "--refresh", "--security")
	case proto.PatchSelected:
		if err := checkNames(ids); err != nil {
			return err
		}
		return run(ctx, log, cLocale, d.cmd(), append([]string{"-y", "upgrade", "--refresh"}, ids...)...)
	}
	return fmt.Errorf("unknown patch mode %q", mode)
}

func (d *Dnf) RebootRequired(ctx context.Context) bool {
	// Exit code 1 means a reboot is required (dnf4 dnf-utils and dnf5 plugin).
	out, code, err := output(ctx, cLocale, d.cmd(), "needs-restarting", "-r")
	if err == nil && (code == 0 || code == 1) && strings.Contains(strings.ToLower(out), "reboot") {
		return code == 1
	}
	// Fallback: newest installed kernel differs from the running one.
	running, _, err := output(ctx, nil, "uname", "-r")
	if err != nil {
		return false
	}
	newest, _, err := output(ctx, cLocale, "rpm", "-q", "--last", "kernel-core")
	if err != nil || strings.Contains(newest, "not installed") {
		newest, _, err = output(ctx, cLocale, "rpm", "-q", "--last", "kernel")
	}
	ls := lines(newest)
	if err != nil || len(ls) == 0 || strings.Contains(ls[0], "not installed") {
		return false
	}
	return !strings.Contains(strings.Fields(ls[0])[0], strings.TrimSpace(running))
}

func (d *Dnf) Installed(ctx context.Context, name string, exact bool) ([]string, error) {
	out, _, err := output(ctx, cLocale, "rpm", "-qa", "--qf", `%{NAME} %{VERSION}-%{RELEASE}\n`)
	if err != nil {
		return nil, err
	}
	return filterInstalled(lines(out), name, exact), nil
}
