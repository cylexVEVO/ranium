package pkgmgr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"ranium/internal/proto"
)

// Apt manages Debian/Ubuntu systems.
type Apt struct {
	pins []string // options pointing apt at a preferences file with patch rules (policy.go)
}

var aptEnv = append([]string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "APT_LISTCHANGES_FRONTEND=none"}, cLocale...)

var aptOpts = []string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

func (Apt) Name() string { return "apt" }

func (a Apt) Scan(ctx context.Context, log io.Writer) ([]proto.Update, error) {
	if err := run(ctx, log, aptEnv, "apt-get", "update", "-q"); err != nil {
		fmt.Fprintln(log, "warning: metadata refresh failed, using cached package lists")
	}
	out, code, err := output(ctx, aptEnv, "apt", "list", "--upgradable")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("apt list exited with code %d", code)
	}
	return parseAptUpgradable(out), nil
}

// parseAptUpgradable parses `apt list --upgradable` output, e.g.
//
//	openssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]
func parseAptUpgradable(out string) []proto.Update {
	var ups []proto.Update
	for _, l := range lines(out) {
		if !strings.Contains(l, "[upgradable from:") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		name, suites, _ := strings.Cut(f[0], "/")
		cur := strings.TrimSuffix(l[strings.Index(l, "[upgradable from:")+len("[upgradable from:"):], "]")
		sec := strings.Contains(suites, "-security") // ubuntu: noble-security, debian: bookworm-security
		ups = append(ups, proto.Update{
			ID: name, Name: name, NewVersion: f[1], Arch: f[2], Repo: suites,
			CurrentVersion: strings.TrimSpace(cur),
			Security:       sec,
			Severity:       "unspecified",
		})
	}
	return ups
}

// refresh updates the package lists, except when patch rules are in force: those
// were checked against the lists as they are.
func (a Apt) refresh(ctx context.Context, log io.Writer) {
	if len(a.pins) == 0 {
		_ = run(ctx, log, aptEnv, "apt-get", "update", "-q")
	}
}

func (a Apt) Install(ctx context.Context, mode string, ids []string, log io.Writer) error {
	switch mode {
	case proto.PatchAll:
		a.refresh(ctx, log)
		args := append(append([]string{"upgrade", "--with-new-pkgs"}, aptOpts...), a.pins...)
		out, err := runCapture(ctx, log, aptEnv, "apt-get", args...)
		if err != nil {
			return err
		}
		// upgrade never removes packages, so anything whose new version needs
		// a removal, a held package, or a phased update is "kept back". Look
		// at each one rather than reporting success with updates left over.
		kept := aptSection(out, aptKeptBackHeaders)
		phased := aptSection(out, aptPhasedHeaders)
		if len(phased) > 0 {
			fmt.Fprintf(log, "\nSkipping %d update(s) deferred by phased rollout: %s\n", len(phased), strings.Join(phased, " "))
		}
		if len(kept) == 0 {
			return nil
		}
		fmt.Fprintf(log, "\n%d package(s) were kept back: %s\n", len(kept), strings.Join(kept, " "))
		if err := checkNames(kept); err != nil {
			return err
		}
		return a.upgradeNamed(ctx, log, kept, false, false)
	case proto.PatchSecurity:
		ups, err := a.Scan(ctx, log)
		if err != nil {
			return err
		}
		ids = securityIDs(ups)
		if len(ids) == 0 {
			fmt.Fprintln(log, "No security updates available.")
			return nil
		}
	case proto.PatchSelected:
		a.refresh(ctx, log)
	default:
		return fmt.Errorf("unknown patch mode %q", mode)
	}
	if err := checkNames(ids); err != nil {
		return err
	}
	return a.upgradeNamed(ctx, log, ids, true, mode == proto.PatchSelected)
}

// upgradeNamed upgrades specific packages without ever removing others.
// explicit is true when the administrator picked the packages (security or
// selected mode): then held and phased packages are upgraded or reported as
// failures. For packages kept back by "upgrade all" they are only noted.
// byHand (selected mode) also reports packages that patch rules stand in the
// way of as failures.
//
// Each package is simulated first; those whose upgrade would remove other
// packages or cannot be resolved are left alone and reported in the error.
func (a Apt) upgradeNamed(ctx context.Context, log io.Writer, names []string, explicit, byHand bool) error {
	held := aptHolds(ctx)
	var phased map[string]bool
	if !explicit {
		phased = aptPhased(ctx, names)
	}
	var try, problems []string
	for _, n := range names {
		switch {
		case held[n] || held[aptBaseName(n)]:
			if explicit {
				problems = append(problems, n+": held (apt-mark hold); run 'apt-mark unhold "+n+"' to allow upgrades")
			} else {
				fmt.Fprintf(log, "Skipping %s: held with apt-mark hold.\n", n)
			}
		case phased[n]:
			fmt.Fprintf(log, "Skipping %s: deferred by phased rollout; select it explicitly to install it now.\n", n)
		default:
			try = append(try, n)
		}
	}

	if len(try) > 0 {
		// Fast path: everything at once. Otherwise find the safe subset.
		if reason := aptSimulate(ctx, a.pins, try); reason != "" {
			fmt.Fprintf(log, "Checking %d package(s) individually: %s\n", len(try), reason)
			var ok []string
			for _, n := range try {
				if r := aptSimulate(ctx, a.pins, []string{n}); r != "" {
					if len(a.pins) > 0 && aptSimulate(ctx, nil, []string{n}) == "" {
						r = "needs a package that a patch rule excludes or holds"
						if !byHand {
							fmt.Fprintf(log, "  Leaving out %s: it %s.\n", n, r)
							continue
						}
					}
					fmt.Fprintf(log, "  %s: %s\n", n, r)
					problems = append(problems, n+": "+r)
				} else {
					ok = append(ok, n)
				}
			}
			try = ok
		}
	}
	if len(try) > 0 {
		// --no-remove makes apt abort rather than remove anything, as a
		// guarantee on top of the simulation.
		args := append(append(append([]string{"install", "--only-upgrade", "--no-remove"}, aptOpts...), a.pins...), try...)
		if err := run(ctx, log, aptEnv, "apt-get", args...); err != nil {
			return err
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d update(s) need manual attention:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	return nil
}

var (
	aptKeptBackHeaders = []string{"The following packages have been kept back:", "Not upgrading:"}
	aptPhasedHeaders   = []string{"The following upgrades have been deferred due to phasing:", "Not upgrading yet due to phasing:"}
)

// aptSection returns the package names listed under any of the headers in
// apt-get output (apt 2.x: indented lines after the header; apt 3.x may also
// put names on the header line itself).
func aptSection(out string, headers []string) []string {
	var names []string
	seen := map[string]bool{}
	in := false
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(raw, " ")
		trimmed := strings.TrimSpace(line)
		var rest string
		matched := false
		for _, h := range headers {
			if strings.HasPrefix(trimmed, h) {
				matched, rest = true, strings.TrimPrefix(trimmed, h)
				break
			}
		}
		switch {
		case matched:
			in = true
		case in && line != "" && (line[0] == ' ' || line[0] == '\t'):
			rest = trimmed
		default:
			in = false
			continue
		}
		for _, f := range strings.Fields(rest) {
			if !seen[f] {
				seen[f] = true
				names = append(names, f)
			}
		}
	}
	return names
}

// aptSimulate dry-runs an upgrade of names and returns why it is unsafe, or
// "" if apt would upgrade them without removing anything.
func aptSimulate(ctx context.Context, pins, names []string) string {
	args := append(append([]string{"-s", "-q", "install", "--only-upgrade"}, pins...), names...)
	out, code, err := combined(ctx, aptEnv, "apt-get", args...)
	if err != nil {
		return err.Error()
	}
	return aptSimProblem(out, code)
}

func aptSimProblem(out string, code int) string {
	var removed, errs []string
	for _, l := range lines(out) {
		switch {
		case strings.HasPrefix(l, "Remv "):
			if f := strings.Fields(l); len(f) > 1 {
				removed = append(removed, f[1])
			}
		case strings.HasPrefix(l, "E: "):
			errs = append(errs, strings.TrimPrefix(l, "E: "))
		case strings.Contains(l, " : Depends: "), strings.Contains(l, " : Breaks: "), strings.Contains(l, " : Conflicts: "):
			errs = append(errs, l)
		}
	}
	switch {
	case len(removed) > 0:
		return "upgrading would remove " + strings.Join(removed, ", ") + "; upgrade it manually (apt-get dist-upgrade) if that is intended"
	case code != 0 && len(errs) > 0:
		if len(errs) > 3 {
			errs = append(errs[:3], "...")
		}
		return "dependencies cannot be resolved: " + strings.Join(errs, "; ")
	case code != 0:
		return fmt.Sprintf("apt-get simulation exited with code %d", code)
	}
	return ""
}

// aptHolds returns packages marked with apt-mark hold.
func aptHolds(ctx context.Context) map[string]bool {
	out, _, _ := output(ctx, cLocale, "apt-mark", "showhold")
	held := map[string]bool{}
	for _, l := range lines(out) {
		held[l] = true
		held[aptBaseName(l)] = true
	}
	return held
}

// aptPhased returns which names have a candidate held back by Ubuntu's phased
// updates. Older apt lists those as "kept back" without saying why.
func aptPhased(ctx context.Context, names []string) map[string]bool {
	out, _, _ := output(ctx, cLocale, "apt-cache", append([]string{"policy"}, names...)...)
	return parseAptPhased(out)
}

func parseAptPhased(out string) map[string]bool {
	phased := map[string]bool{}
	cur := ""
	for _, l := range strings.Split(out, "\n") {
		if l != "" && l[0] != ' ' && strings.HasSuffix(l, ":") {
			cur = strings.TrimSuffix(l, ":")
			continue
		}
		if cur != "" && strings.Contains(l, "(phased ") {
			phased[cur] = true
		}
	}
	return phased
}

func aptBaseName(n string) string { b, _, _ := strings.Cut(n, ":"); return b }

// combined runs a command and returns stdout and stderr together.
func combined(ctx context.Context, env []string, name string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	b, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(b), ee.ExitCode(), nil
	}
	if err != nil {
		return "", -1, err
	}
	return string(b), 0, nil
}

func (Apt) RebootRequired(context.Context) bool {
	_, err := os.Stat("/var/run/reboot-required")
	return err == nil
}

func (Apt) Installed(ctx context.Context, name string, exact bool) ([]string, error) {
	out, _, err := output(ctx, cLocale, "dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Package} ${Version}\n")
	if err != nil {
		return nil, err
	}
	var rows []string
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) == 3 && strings.HasPrefix(f[0], "ii") {
			rows = append(rows, f[1]+" "+f[2])
		}
	}
	return filterInstalled(rows, name, exact), nil
}
