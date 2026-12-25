package pkgmgr

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"ranium/internal/proto"
)

// ruleEnforcer installs updates while keeping the package manager from touching
// anything in blocked, also when another package depends on it. mode and ids
// are as for Manager.Install; ids and blocked have been validated.
type ruleEnforcer interface {
	Manager
	installExcept(ctx context.Context, mode string, ids []string, b blocked, log io.Writer) error
}

// blocked is what patch rules keep from being installed right now.
type blocked struct {
	patterns []string          // excluded: package names with * wildcards
	names    map[string]string // available updates that are excluded or held -> why
}

// all lists everything blocked, sorted, for a command line or config file.
func (b blocked) all() []string {
	l := slices.Clone(b.patterns)
	for n := range b.names {
		l = append(l, n)
	}
	slices.Sort(l)
	return slices.Compact(l)
}

func (b blocked) has(name string) bool {
	if _, ok := b.names[name]; ok {
		return true
	}
	p := proto.PatchPolicy{Exclude: b.patterns}
	return p.Excludes(name)
}

// InstallPatch runs a patch job, enforcing its patch rules if it has any.
//
// The rules are applied to a fresh scan, so they also hold for updates that
// were published after the server built the job. Nothing here changes the
// package manager's configuration: whatever happens to the agent, no hold, pin
// or exclusion stays behind.
func InstallPatch(ctx context.Context, m Manager, p proto.PatchParams, log io.Writer) error {
	if p.Policy == nil {
		return m.Install(ctx, p.Mode, p.Packages, log)
	}
	re, ok := m.(ruleEnforcer)
	if !ok {
		// Windows installs exactly the update IDs in the job, which the server
		// has already checked against the rules.
		if m.Name() == "windows" && p.Mode == proto.PatchSelected {
			if len(p.Packages) == 0 {
				fmt.Fprintln(log, "Nothing to install.")
				return nil
			}
			return m.Install(ctx, p.Mode, p.Packages, log)
		}
		return fmt.Errorf("patch rules cannot be enforced with %s", m.Name())
	}
	for _, pat := range p.Policy.Exclude {
		if !proto.ValidPattern(pat) {
			return fmt.Errorf("invalid package pattern %q", pat)
		}
	}
	if d, ok := m.(*Dnf); ok {
		// dnf5's makecache, as used by Scan, may settle for older metadata.
		_ = run(ctx, log, cLocale, d.cmd(), "-q", "makecache", "--refresh")
	}
	fresh, err := m.Scan(ctx, log)
	if err != nil {
		return fmt.Errorf("checking patch rules: %w", err)
	}
	b, ids, left, err := applyRules(p, fresh)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		fmt.Fprintf(log, "\nLeft out by patch rules:\n  %s\n\n", strings.Join(left, "\n  "))
	}
	if len(ids) == 0 {
		fmt.Fprintln(log, "Nothing to install.")
	} else if err := re.installExcept(ctx, p.Policy.Mode, ids, b, log); err != nil {
		return err
	}
	if p.Policy.Mode == proto.PatchSelected && len(left) > 0 {
		// Someone asked for exactly these, so don't report success.
		return fmt.Errorf("%d selected update(s) not installed because of patch rules", len(left))
	}
	return nil
}

// SelectUpdates works out which of the available updates a patch job installs,
// and what its patch rules leave out, for devices that aren't updated through a
// package manager on this machine.
func SelectUpdates(p proto.PatchParams, fresh []proto.Update) (ids, left []string, err error) {
	if p.Policy == nil {
		p.Policy = &proto.PatchPolicy{Mode: p.Mode}
	}
	_, ids, left, err = applyRules(p, fresh)
	return ids, left, err
}

// applyRules sorts the available updates into what to install and what is
// blocked. left says which of the wanted updates were left out and why.
func applyRules(p proto.PatchParams, fresh []proto.Update) (b blocked, ids, left []string, err error) {
	b = blocked{patterns: p.Policy.Exclude, names: map[string]string{}}
	for _, u := range fresh {
		if why := p.Policy.Blocks(u); why != "" {
			b.names[u.ID] = why
		}
	}
	for _, u := range fresh {
		switch p.Policy.Mode {
		case proto.PatchAll:
		case proto.PatchSecurity:
			if !u.Security {
				continue
			}
		case proto.PatchSelected:
			if !slices.Contains(p.Packages, u.ID) {
				continue
			}
		default:
			return b, nil, nil, fmt.Errorf("unknown patch mode %q", p.Policy.Mode)
		}
		if why, ok := b.names[u.ID]; ok {
			left = append(left, u.ID+": "+why)
		} else {
			ids = append(ids, u.ID)
		}
	}
	slices.Sort(ids)
	slices.Sort(left)
	ids, left = slices.Compact(ids), slices.Compact(left)
	for _, l := range [][]string{ids, b.nameList()} {
		if len(l) > 0 {
			if err := checkNames(l); err != nil {
				return b, nil, nil, err
			}
		}
	}
	return b, ids, left, nil
}

func (b blocked) nameList() []string { return blocked{names: b.names}.all() }

// --- apt --------------------------------------------------------------------

// installExcept gives every version of a blocked package a negative pin
// priority, which makes apt treat it as not available: it is neither upgraded
// nor pulled in, and what depends on a newer version of it is kept back.
//
// apt takes the first record naming a package, and reads /etc/apt/preferences
// before preferences.d. So the pins go into a temporary stand-in for that file,
// ahead of its own content; a file in preferences.d could be overruled.
func (a *Apt) installExcept(ctx context.Context, mode string, ids []string, b blocked, log io.Writer) error {
	own, err := os.ReadFile("/etc/apt/preferences")
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	dir, err := os.MkdirTemp("", "ranium-apt-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// apt drops privileges for downloads, though it reads this before that.
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	file := filepath.Join(dir, "preferences")
	if err := os.WriteFile(file, []byte(aptPins(b.all())+string(own)), 0o644); err != nil {
		return err
	}
	pinned := &Apt{pins: []string{"-o", "Dir::Etc::Preferences=" + file}}
	// Prove that apt honours the file before relying on it.
	if err := pinned.checkPins(ctx, b); err != nil {
		return err
	}
	if mode == proto.PatchSecurity {
		return pinned.upgradeNamed(ctx, log, ids, true, false)
	}
	return pinned.Install(ctx, mode, ids, log)
}

func aptPins(names []string) string {
	var s strings.Builder
	for _, n := range names {
		fmt.Fprintf(&s, "Package: %s\nPin: release *\nPin-Priority: -1\n\n", n)
	}
	return s.String()
}

func (a *Apt) checkPins(ctx context.Context, b blocked) error {
	names := b.nameList()
	if len(names) == 0 {
		return nil
	}
	out, _, err := output(ctx, cLocale, "apt-cache", append(append([]string{"policy"}, a.pins...), names...)...)
	if err != nil {
		return err
	}
	if n := aptCandidate(out); n != "" {
		return fmt.Errorf("apt does not honour the patch rule for %s; nothing was installed", n)
	}
	return nil
}

// aptCandidate returns the first package in `apt-cache policy` output that apt
// would install another version of.
func aptCandidate(out string) string {
	name, installed := "", ""
	for _, l := range strings.Split(out, "\n") {
		if l != "" && l[0] != ' ' && strings.HasSuffix(l, ":") {
			name = strings.TrimSuffix(l, ":")
		}
		if v, ok := strings.CutPrefix(l, "  Installed: "); ok {
			installed = v
		}
		if v, ok := strings.CutPrefix(l, "  Candidate: "); ok && v != "(none)" && v != installed {
			return name
		}
	}
	return ""
}

// --- dnf --------------------------------------------------------------------

// installExcept hides blocked packages from dnf with --exclude, for this run
// only. best=False makes dnf skip what depends on them; with RHEL's default it
// would give up on the whole transaction. dnf also refuses to let another
// package replace (obsolete) an installed one that is excluded.
func (d *Dnf) installExcept(ctx context.Context, mode string, ids []string, b blocked, log io.Writer) error {
	if err := run(ctx, log, cLocale, d.cmd(), dnfArgs(mode, ids, b)...); err != nil {
		return err
	}
	rest, code, err := output(ctx, cLocale, d.cmd(), "-q", "repoquery", "--upgrades", "--latest-limit=1", "--qf", `%{name}|%{evr}|%{arch}|%{repoid}\n`)
	if err != nil || code != 0 {
		return nil // the scan that follows every patch job shows what is left
	}
	var skipped []string
	for _, u := range parseDnfRepoquery(rest) {
		if slices.Contains(ids, u.ID) {
			skipped = append(skipped, u.ID)
		}
	}
	return reportSkipped(log, mode, skipped)
}

func dnfArgs(mode string, ids []string, b blocked) []string {
	// The rules were checked against the metadata as it is: don't refresh it.
	args := []string{"-y", "upgrade", "--setopt=best=False", "--setopt=*.metadata_expire=-1"}
	for _, n := range b.all() {
		args = append(args, "--exclude="+n)
	}
	switch mode {
	case proto.PatchSecurity:
		args = append(args, "--security")
	case proto.PatchSelected:
		args = append(args, ids...)
	}
	return args
}

// reportSkipped mentions updates the package manager could not install without
// a blocked package. That only counts as a failure if they were picked by hand.
func reportSkipped(log io.Writer, mode string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	const why = "they need a package that a patch rule excludes or holds, or have other dependency problems"
	if mode == proto.PatchSelected {
		return fmt.Errorf("%d selected update(s) not installed: %s: %s", len(names), why, strings.Join(names, ", "))
	}
	fmt.Fprintf(log, "\nLeft out %d update(s); %s: %s\n", len(names), why, strings.Join(names, " "))
	return nil
}

// --- apk --------------------------------------------------------------------

// installExcept simulates first: apk has no way to exclude a package short of
// adding a constraint to /etc/apk/world, which would outlast a crash. Updates
// whose simulation touches a blocked package are left out. It names packages to
// `apk upgrade` rather than `apk add`, which would add them to world.
func (a *Apk) installExcept(ctx context.Context, mode string, ids []string, b blocked, log io.Writer) error {
	touches := func(names []string) (string, error) {
		out, code, err := combined(ctx, nil, "apk", append(apkUpgradeArgs, append([]string{"--simulate"}, names...)...)...)
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", fmt.Errorf("apk simulation exited with code %d: %s", code, strings.TrimSpace(out))
		}
		return apkTouches(out, b), nil
	}
	hit, err := touches(ids)
	if err != nil {
		return err
	}
	var skipped []string
	if hit != "" {
		fmt.Fprintf(log, "Checking %d package(s) individually: together they would change %s, which a patch rule excludes or holds.\n", len(ids), hit)
		var ok []string
		for _, n := range ids {
			hit, err := touches([]string{n})
			if err != nil {
				return err
			}
			if hit != "" {
				fmt.Fprintf(log, "  Leaving out %s: it would change %s.\n", n, hit)
				skipped = append(skipped, n)
			} else {
				ok = append(ok, n)
			}
		}
		ids = ok
		if len(ids) > 0 {
			if hit, err = touches(ids); err != nil {
				return err
			}
			if hit != "" {
				return fmt.Errorf("the remaining updates would still change %s, which a patch rule excludes or holds; nothing was installed", hit)
			}
		}
	}
	if len(ids) > 0 {
		if err := run(ctx, log, nil, "apk", append(apkUpgradeArgs, ids...)...); err != nil {
			return err
		}
	}
	return reportSkipped(log, mode, skipped)
}

// Without --no-self-upgrade apk may upgrade itself first, which it does not
// show in a simulation.
var apkUpgradeArgs = []string{"upgrade", "--no-interactive", "--no-self-upgrade"}

var apkStepRe = regexp.MustCompile(`^\(\s*\d+/\d+\) \w+ ([^\s@]+)`)

// apkTouches returns a blocked package that an apk transaction would change in
// any way: "(1/2) Upgrading musl (1.2.5-r0 -> 1.2.5-r1)".
func apkTouches(out string, b blocked) string {
	for _, l := range lines(out) {
		if m := apkStepRe.FindStringSubmatch(l); m != nil && b.has(m[1]) {
			return m[1]
		}
	}
	return ""
}
