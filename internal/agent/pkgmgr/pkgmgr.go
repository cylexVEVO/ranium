// Package pkgmgr abstracts the operating system's package / update manager.
package pkgmgr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"

	"ranium/internal/proto"
)

// Manager is implemented once per supported package manager.
type Manager interface {
	Name() string
	// Scan refreshes metadata (best effort) and lists available updates.
	Scan(ctx context.Context, log io.Writer) ([]proto.Update, error)
	// Install applies updates. ids holds Update.ID values for PatchSelected.
	Install(ctx context.Context, mode string, ids []string, log io.Writer) error
	// RebootRequired reports whether a reboot is pending to finish updates.
	RebootRequired(ctx context.Context) bool
	// Installed lists installed packages as "name version" rows. If exact is
	// true only packages named exactly `name` are returned, otherwise packages
	// whose name contains `name` (case-insensitive). An empty name lists all.
	Installed(ctx context.Context, name string, exact bool) ([]string, error)
}

// ErrUnsupported is returned when an operation makes no sense for a manager.
var ErrUnsupported = errors.New("not supported by this package manager")

// Detect picks the manager for the running system.
func Detect() Manager {
	if runtime.GOOS == "windows" {
		return &Windows{}
	}
	switch {
	case has("apk"):
		return &Apk{}
	case has("apt-get") && has("dpkg-query"):
		return &Apt{}
	case has("dnf") || has("dnf5"):
		return &Dnf{bin: firstOf("dnf", "dnf5")}
	}
	return None{}
}

func has(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

func firstOf(bins ...string) string {
	for _, b := range bins {
		if has(b) {
			return b
		}
	}
	return bins[0]
}

// None is used when no supported package manager is present.
type None struct{}

func (None) Name() string { return "none" }
func (None) Scan(context.Context, io.Writer) ([]proto.Update, error) {
	return nil, fmt.Errorf("no supported package manager found")
}
func (None) Install(context.Context, string, []string, io.Writer) error {
	return fmt.Errorf("no supported package manager found")
}
func (None) RebootRequired(context.Context) bool { return false }
func (None) Installed(context.Context, string, bool) ([]string, error) {
	return nil, ErrUnsupported
}

// run executes a command, streaming combined output to log.
func run(ctx context.Context, log io.Writer, env []string, name string, args ...string) error {
	fmt.Fprintf(log, "$ %s %s\n", name, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout = log
	cmd.Stderr = log
	err := cmd.Run()
	if err != nil {
		fmt.Fprintf(log, "-> %v\n", err)
	}
	return err
}

// runCapture is run, but also returns the combined output for parsing.
func runCapture(ctx context.Context, log io.Writer, env []string, name string, args ...string) (string, error) {
	var buf bytes.Buffer
	err := run(ctx, io.MultiWriter(log, &buf), env, name, args...)
	return buf.String(), err
}

// output executes a command and returns its stdout. The exit code is
// returned separately so callers can treat non-zero codes as data.
func output(ctx context.Context, env []string, name string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return stdout.String(), ee.ExitCode(), nil
	}
	if err != nil {
		return "", -1, err
	}
	return stdout.String(), 0, nil
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// filterInstalled applies the exact/contains name filter to "name version" rows.
func filterInstalled(rows []string, name string, exact bool) []string {
	if name == "" {
		return rows
	}
	needle := strings.ToLower(name)
	var out []string
	for _, r := range rows {
		pkg, _, _ := strings.Cut(r, " ")
		pkg = strings.ToLower(pkg)
		if (exact && pkg == needle) || (!exact && strings.Contains(pkg, needle)) {
			out = append(out, r)
		}
	}
	return out
}

// securityIDs returns the IDs of security updates in a scan result.
func securityIDs(updates []proto.Update) []string {
	var ids []string
	for _, u := range updates {
		if u.Security {
			ids = append(ids, u.ID)
		}
	}
	return ids
}

var cLocale = []string{"LANG=C", "LC_ALL=C"}

var validPkg = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:~@-]*$`)

// checkNames rejects anything that is not a plain package name so that
// server-supplied values can never be interpreted as command-line options.
func checkNames(ids []string) error {
	if len(ids) == 0 {
		return fmt.Errorf("no packages selected")
	}
	for _, id := range ids {
		if !validPkg.MatchString(id) {
			return fmt.Errorf("invalid package name %q", id)
		}
	}
	return nil
}
