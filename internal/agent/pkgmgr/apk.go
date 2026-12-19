package pkgmgr

import (
	"context"
	"fmt"
	"io"
	"strings"

	"ranium/internal/proto"
)

// Apk manages Alpine Linux systems.
type Apk struct{}

func (Apk) Name() string { return "apk" }

func (a Apk) Scan(ctx context.Context, log io.Writer) ([]proto.Update, error) {
	if err := run(ctx, log, nil, "apk", "update", "-q"); err != nil {
		fmt.Fprintln(log, "warning: index refresh failed, using cached indexes")
	}
	out, code, err := output(ctx, nil, "apk", "list", "--upgradable")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("apk list exited with code %d", code)
	}
	return parseApkUpgradable(out), nil
}

// parseApkUpgradable parses `apk list --upgradable` output, e.g.
//
//	musl-1.2.5-r1 x86_64 {musl} (MIT) [upgradable from: musl-1.2.5-r0]
func parseApkUpgradable(out string) []proto.Update {
	var ups []proto.Update
	for _, l := range lines(out) {
		i := strings.Index(l, "[upgradable from:")
		if i < 0 {
			continue
		}
		f := strings.Fields(l)
		name, ver := splitApkPkg(f[0])
		if name == "" {
			continue
		}
		_, cur := splitApkPkg(strings.TrimSpace(strings.TrimSuffix(l[i+len("[upgradable from:"):], "]")))
		repo := ""
		if len(f) > 2 {
			repo = strings.Trim(f[2], "{}")
		}
		arch := ""
		if len(f) > 1 {
			arch = f[1]
		}
		ups = append(ups, proto.Update{
			ID: name, Name: name, NewVersion: ver, CurrentVersion: cur, Arch: arch, Repo: repo,
			Severity: "unspecified",
		})
	}
	return ups
}

// splitApkPkg splits "name-1.2.3-r0" into ("name", "1.2.3-r0").
func splitApkPkg(s string) (string, string) {
	rel := strings.LastIndex(s, "-")
	if rel <= 0 {
		return "", ""
	}
	ver := strings.LastIndex(s[:rel], "-")
	if ver <= 0 {
		return "", ""
	}
	return s[:ver], s[ver+1:]
}

func (a Apk) Install(ctx context.Context, mode string, ids []string, log io.Writer) error {
	switch mode {
	case proto.PatchAll:
		_ = run(ctx, log, nil, "apk", "update", "-q")
		return run(ctx, log, nil, "apk", "upgrade", "--no-interactive")
	case proto.PatchSecurity:
		return fmt.Errorf("apk does not publish security classifications; deploy with mode 'all' or 'selected' for Alpine endpoints")
	case proto.PatchSelected:
		if err := checkNames(ids); err != nil {
			return err
		}
		_ = run(ctx, log, nil, "apk", "update", "-q")
		return run(ctx, log, nil, "apk", append([]string{"add", "--upgrade", "--no-interactive"}, ids...)...)
	}
	return fmt.Errorf("unknown patch mode %q", mode)
}

// RebootRequired compares the running kernel with the installed kernel package.
// uname -r looks like "6.6.31-0-lts"; the package is linux-lts-6.6.31-r0.
func (a Apk) RebootRequired(ctx context.Context) bool {
	running, _, err := output(ctx, nil, "uname", "-r")
	if err != nil {
		return false
	}
	parts := strings.Split(strings.TrimSpace(running), "-")
	if len(parts) < 3 {
		return false
	}
	flavor := parts[len(parts)-1]
	runningVer := parts[0] + "-r" + parts[1]
	rows, err := a.Installed(ctx, "linux-"+flavor, true)
	if err != nil || len(rows) == 0 {
		return false // containers and custom kernels
	}
	_, installed, _ := strings.Cut(rows[0], " ")
	return installed != runningVer
}

func (Apk) Installed(ctx context.Context, name string, exact bool) ([]string, error) {
	out, _, err := output(ctx, nil, "apk", "list", "--installed")
	if err != nil {
		return nil, err
	}
	var rows []string
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if n, v := splitApkPkg(f[0]); n != "" {
			rows = append(rows, n+" "+v)
		}
	}
	return filterInstalled(rows, name, exact), nil
}
