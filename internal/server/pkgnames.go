package server

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"ranium/internal/proto"
)

// Distributions give some packages different names. This lists common ones,
// by source package, as found in the advisories of December 2026. Names that
// are the same everywhere aren't listed.
//
// A name may be in several rows, since some distributions put the version in
// it. That does no harm: only the same upstream version is matched.
var packageNames = func() []map[string][]string {
	var out []map[string][]string
	add := func(deb, rpm, apk string) {
		out = append(out, map[string][]string{
			proto.SoftwareDeb: strings.Fields(deb), proto.SoftwareRPM: strings.Fields(rpm), proto.SoftwareAPK: strings.Fields(apk),
		})
	}
	for line := range strings.Lines(`
		linux              | kernel                       | linux-lts linux-stable
		apache2            | httpd                        | apache2
		bind9              | bind                         | bind
		cyrus-sasl2        | cyrus-sasl                   | cyrus-sasl
		docker.io          | moby-engine docker           | docker
		exim4              | exim                         | exim
		firefox-esr        | firefox                      | firefox-esr firefox
		gdk-pixbuf         | gdk-pixbuf2                  | gdk-pixbuf
		glib2.0            | glib2                        | glib
		gnupg2             | gnupg2                       | gnupg
		gnutls28           | gnutls                       | gnutls
		grub2              | grub2                        | grub
		gst-plugins-bad1.0 | gstreamer1-plugins-bad-free  | gst-plugins-bad
		gst-plugins-base1.0 | gstreamer1-plugins-base     | gst-plugins-base
		gst-plugins-good1.0 | gstreamer1-plugins-good     | gst-plugins-good
		imagemagick        | ImageMagick                  | imagemagick
		libcap2            | libcap                       | libcap
		libgcrypt20        | libgcrypt                    | libgcrypt
		libgd2             | gd                           | gd
		libpng1.6          | libpng                       | libpng
		libsoup2.4         | libsoup                      | libsoup
		libtasn1-6         | libtasn1                     | libtasn1
		libx11             | libX11                       | libx11
		mariadb mariadb-10.5 mariadb-10.6 | mariadb mariadb10.11 mariadb11.8 | mariadb
		mysql-8.0 mysql-8.4 | mysql mysql8.0 mysql8.4     |
		network-manager    | NetworkManager               | networkmanager
		openjpeg2          | openjpeg2                    | openjpeg
		pam                | pam                          | linux-pam
		policykit-1        | polkit                       | polkit
		qemu               | qemu qemu-kvm                | qemu
		shadow             | shadow-utils                 | shadow
		sqlite3            | sqlite                       | sqlite
		tiff               | libtiff                      | tiff
		webkit2gtk         | webkit2gtk3 webkitgtk        | webkit2gtk
		wpa                | wpa_supplicant hostapd       | wpa_supplicant hostapd
		xorg-server        | xorg-x11-server              | xorg-server
		xwayland           | xorg-x11-server-Xwayland     | xwayland
		xz-utils           | xz                           | xz
	`) {
		if f := strings.Split(line, "|"); len(f) == 3 {
			add(f[0], f[1], f[2])
		}
	}
	for v := 13; v <= 18; v++ {
		add(fmt.Sprintf("postgresql-%d", v), fmt.Sprintf("postgresql postgresql%d", v), fmt.Sprintf("postgresql%d", v))
	}
	for v := 9; v <= 14; v++ {
		add(fmt.Sprintf("python3.%d", v), fmt.Sprintf("python3 python3.%d", v), "python3")
	}
	for v := 19; v <= 27; v++ {
		add(fmt.Sprintf("golang-1.%d", v), "golang", "go")
	}
	for _, v := range []string{"7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"} {
		add("php"+v, "php", "php"+strings.ReplaceAll(v, ".", ""))
	}
	for _, v := range []string{"2.7", "3.0", "3.1", "3.2", "3.3", "3.4"} {
		add("ruby"+v, "ruby", "ruby")
	}
	add("nodejs", "nodejs nodejs18 nodejs20 nodejs22 nodejs24", "nodejs nodejs-current")
	return out
}()

// packageAliases finds rows by kind and name.
var packageAliases = func() map[[2]string][]int {
	out := map[[2]string][]int{}
	for i, row := range packageNames {
		for kind, names := range row {
			for _, name := range names {
				out[[2]string{kind, name}] = append(out[[2]string{kind, name}], i)
			}
		}
	}
	return out
}()

// kernelBinary matches the packages that contain a kernel. Others built with
// it, such as headers and perf, don't have its vulnerabilities.
var kernelBinary = map[string]*regexp.Regexp{
	proto.SoftwareRPM: regexp.MustCompile(`^kernel(-core|-modules.*)?$`),
	proto.SoftwareAPK: regexp.MustCompile(`^linux-(lts|virt|stable)$`),
}

// otherNames returns what distributions with another kind of package, or
// another way to name them, call a source package. binary is the installed
// package.
func otherNames(from, source, binary, to string) []string {
	var out []string
	add := func(name string) {
		if name != source && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	for _, i := range packageAliases[[2]string{from, source}] {
		row := packageNames[i]
		if re := kernelBinary[from]; re != nil && row[proto.SoftwareRPM][0] == "kernel" && !re.MatchString(binary) {
			continue
		}
		for _, name := range row[to] {
			add(name)
		}
	}
	// Python modules: python-urllib3, and py3-urllib3 on Alpine. AlmaLinux
	// lists the binary package, python3-urllib3.
	prefix := "python-"
	if from == proto.SoftwareAPK {
		prefix = "py3-"
	}
	if module, ok := strings.CutPrefix(source, prefix); ok && from != to {
		switch to {
		case proto.SoftwareDeb:
			add("python-" + module)
		case proto.SoftwareRPM:
			add("python-" + module)
			add("python3-" + module)
		case proto.SoftwareAPK:
			add("py3-" + module)
		}
	}
	return out
}

var (
	kernelName    = regexp.MustCompile(`^(linux|kernel)(-|$)`)
	notKernelName = regexp.MustCompile(`^linux-(pam|firmware|atm|base)$`)
)

// isKernel tells whether a source package is some build of the Linux kernel.
func isKernel(source string) bool {
	return kernelName.MatchString(source) && !notKernelName.MatchString(source)
}

// vagueKernel tells whether a kernel's version hides what is in it. RHEL and
// Ubuntu stay at x.y.0 and count their patches in the revision.
func vagueKernel(pkg, upstream string) bool {
	return isKernel(pkg) && strings.HasSuffix(upstream, ".0")
}
