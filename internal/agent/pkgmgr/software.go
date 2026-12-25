package pkgmgr

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"ranium/internal/proto"
)

// Software lists everything installed, with the details the inventory stores.
// It reads the package database directly, so it also works on rpm systems
// that have no supported update manager.
func Software(ctx context.Context) (kind string, items []proto.Software, err error) {
	switch {
	case runtime.GOOS == "windows":
		entries, err := readUninstallKeys()
		return proto.SoftwareWindows, windowsSoftware(entries), err
	case has("apk"):
		items, err = apkSoftware(ctx)
		return proto.SoftwareAPK, items, err
	case has("dpkg-query"):
		items, err = dpkgSoftware(ctx)
		return proto.SoftwareDeb, items, err
	case has("rpm"):
		items, err = rpmSoftware(ctx)
		return proto.SoftwareRPM, items, err
	}
	return "", nil, ErrUnsupported
}

// query runs a package manager query. An empty answer counts as a failure,
// because it would wipe the endpoint's inventory.
func query(ctx context.Context, name string, args ...string) (string, error) {
	out, code, err := output(ctx, cLocale, name, args...)
	if err != nil {
		return "", err
	}
	if code != 0 || strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("%s exited with code %d and listed no usable packages", name, code)
	}
	return out, nil
}

// --- dpkg -------------------------------------------------------------------

func dpkgSoftware(ctx context.Context) ([]proto.Software, error) {
	out, err := query(ctx, "dpkg-query", "-W",
		"-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${Maintainer}\n")
	if err != nil {
		return nil, err
	}
	return parseDpkgSoftware(out), nil
}

func parseDpkgSoftware(out string) []proto.Software {
	var items []proto.Software
	for l := range strings.Lines(out) {
		f := strings.Split(strings.TrimRight(l, "\r\n"), "\t")
		if len(f) != 7 || len(f[0]) < 2 {
			continue
		}
		// The second letter is the current state. Anything unpacked has its
		// files on disk; n, c and H don't.
		if !strings.ContainsRune("iUFWt", rune(f[0][1])) {
			continue
		}
		maintainer, _, _ := strings.Cut(f[6], "<") // drop the email address
		items = append(items, proto.Software{Name: f[1], Version: f[2], Arch: f[3], Source: f[4], SourceVersion: f[5], Publisher: maintainer})
	}
	return items
}

// --- rpm --------------------------------------------------------------------

func rpmSoftware(ctx context.Context) ([]proto.Software, error) {
	const format = `%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{VENDOR}\t`
	out, err := query(ctx, "rpm", "-qa", "--qf", format+`%{MODULARITYLABEL}\n`)
	if err != nil { // rpm before 4.14 doesn't know modules and rejects the tag
		out, err = query(ctx, "rpm", "-qa", "--qf", format+`(none)\n`)
	}
	if err != nil {
		return nil, err
	}
	return parseRPMSoftware(out), nil
}

func parseRPMSoftware(out string) []proto.Software {
	type row struct{ name, epoch, vr, arch, srpm, vendor, module string }
	var rows []row
	// SOURCERPM has no epoch, and subpackages may set their own: perl-Errno
	// has epoch 0 while perl has 4. A package with the same version and
	// release as the source package has the source's epoch.
	srcEpoch := map[string]string{}
	for l := range strings.Lines(out) {
		f := strings.Split(strings.TrimRight(l, "\r\n"), "\t")
		if len(f) != 7 || f[0] == "gpg-pubkey" { // imported keys, not packages
			continue
		}
		for i := range f {
			if f[i] == "(none)" {
				f[i] = ""
			}
		}
		if f[1] == "0" {
			f[1] = ""
		}
		r := row{f[0], f[1], f[2], f[3], f[4], f[5], f[6]}
		if _, vr := splitSourceRPM(r.srpm); vr == r.vr {
			srcEpoch[r.srpm] = r.epoch
		}
		rows = append(rows, r)
	}
	items := make([]proto.Software, 0, len(rows))
	for _, r := range rows {
		s := proto.Software{Name: r.name, Version: withEpoch(r.epoch, r.vr), Arch: r.arch, Publisher: r.vendor}
		if name, vr := splitSourceRPM(r.srpm); name != "" {
			epoch, ok := srcEpoch[r.srpm]
			if !ok {
				epoch = r.epoch
			}
			s.Source, s.SourceVersion = name, withEpoch(epoch, vr)
		}
		// name:stream:version:context[:arch]
		if m := strings.SplitN(r.module, ":", 3); len(m) == 3 {
			s.Module = m[0] + ":" + m[1]
		}
		items = append(items, s)
	}
	return items
}

func withEpoch(epoch, vr string) string {
	if epoch == "" {
		return vr
	}
	return epoch + ":" + vr
}

// splitSourceRPM splits "openssl-3.0.7-24.el9.src.rpm" into its name and
// version-release.
func splitSourceRPM(s string) (name, vr string) {
	s, ok := strings.CutSuffix(s, ".rpm")
	if !ok {
		return "", ""
	}
	if i := strings.LastIndexByte(s, '.'); i > 0 { // .src or .nosrc
		s = s[:i]
	}
	return splitApkPkg(s) // same name-version-release layout
}

// --- apk --------------------------------------------------------------------

func apkSoftware(ctx context.Context) ([]proto.Software, error) {
	out, err := query(ctx, "apk", "list", "--installed")
	if err != nil {
		return nil, err
	}
	return parseApkSoftware(out), nil
}

// parseApkSoftware parses `apk list --installed` output, e.g.
//
//	libcrypto3-3.3.2-r1 x86_64 {openssl} (Apache-2.0) [installed]
func parseApkSoftware(out string) []proto.Software {
	var items []proto.Software
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 3 || strings.HasPrefix(f[0], ".") || !strings.HasPrefix(f[2], "{") {
			continue // virtual packages (.build-deps-...), warnings
		}
		name, ver := splitApkPkg(f[0])
		if name == "" {
			continue
		}
		s := proto.Software{Name: name, Version: ver, Arch: f[1], Source: strings.Trim(f[2], "{}")}
		if s.Source != "" {
			s.SourceVersion = ver // subpackages share the origin's version
		}
		items = append(items, s)
	}
	return items
}

// --- windows ----------------------------------------------------------------

// uninstallEntry is one subkey of a registry Uninstall key.
type uninstallEntry struct {
	displayName, displayVersion, publisher string
	view32                                 bool // from the 32-bit registry view
}

// windowsSoftware converts registry entries. Entries without a display name
// aren't programs. The architecture is that of the registry view, which is
// the installer's and not always the program's.
func windowsSoftware(entries []uninstallEntry) []proto.Software {
	var items []proto.Software
	for _, e := range entries {
		if strings.TrimSpace(e.displayName) == "" {
			continue
		}
		arch := "64-bit"
		if e.view32 {
			arch = "32-bit"
		}
		items = append(items, proto.Software{Name: e.displayName, Version: e.displayVersion, Arch: arch, Publisher: e.publisher})
	}
	return items
}
