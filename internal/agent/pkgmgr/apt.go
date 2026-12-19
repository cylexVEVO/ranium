package pkgmgr

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"ranium/internal/proto"
)

// Apt manages Debian/Ubuntu systems.
type Apt struct{}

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

func (a Apt) Install(ctx context.Context, mode string, ids []string, log io.Writer) error {
	switch mode {
	case proto.PatchAll:
		_ = run(ctx, log, aptEnv, "apt-get", "update", "-q")
		args := append([]string{"upgrade", "--with-new-pkgs"}, aptOpts...)
		return run(ctx, log, aptEnv, "apt-get", args...)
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
		_ = run(ctx, log, aptEnv, "apt-get", "update", "-q")
	default:
		return fmt.Errorf("unknown patch mode %q", mode)
	}
	if err := checkNames(ids); err != nil {
		return err
	}
	args := append(append([]string{"install", "--only-upgrade"}, aptOpts...), ids...)
	return run(ctx, log, aptEnv, "apt-get", args...)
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
