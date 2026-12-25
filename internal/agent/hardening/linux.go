//go:build !windows

package hardening

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

// linux holds what the checks look at, so that tests can point them at a
// directory and made-up command output.
type linux struct {
	root    string // prefix of every path
	rootUID uint32 // owner that system files must have
	// run returns a command's standard output. The error is errNotInstalled
	// if there is no such command.
	run       func(ctx context.Context, name string, args ...string) (string, error)
	sshActive func(ctx context.Context) bool
	container bool

	users map[uint32]string
}

var errNotInstalled = errors.New("not installed")

func platformChecks(ctx context.Context) map[string]check {
	l := &linux{run: runCommand, sshActive: sshActive}
	l.container = l.inContainer()
	return l.checks()
}

func (l *linux) checks() map[string]check {
	plain := func(fn func() ([]string, error)) check {
		return func(context.Context) ([]string, error) { return fn() }
	}
	return map[string]check{
		"ssh-root-password":        l.sshMatches(l.sshRootPassword, l.matchesRoot),
		"ssh-password-login":       l.sshMatches(sshPasswordLogin, anyMatch),
		"ssh-empty-passwords":      l.sshMatches(sshEmptyPasswords, anyMatch),
		"ssh-weak-crypto":          l.ssh(sshWeakCrypto),
		"empty-passwords":          plain(l.emptyPasswords),
		"extra-root-accounts":      plain(l.extraRootAccounts),
		"weak-password-hashes":     plain(l.weakHashes),
		"passwordless-sudo":        plain(l.passwordlessSudo),
		"sensitive-file-access":    plain(l.sensitiveFiles),
		"root-run-files":           plain(l.rootRunFiles),
		"setuid-shells":            plain(l.setuidShells),
		"shared-directories":       plain(l.sharedDirectories),
		"docker-socket":            plain(l.dockerSocket),
		"firewall":                 l.firewall,
		"kernel-protections":       plain(l.kernelProtections),
		"mandatory-access-control": plain(l.mandatoryAccessControl),
		"unsigned-packages":        l.unsignedPackages,
		"secure-boot":              plain(l.secureBoot),
	}
}

// --- helpers ----------------------------------------------------------------

func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} { // may be missing from PATH
			if p, err2 := exec.LookPath(filepath.Join(dir, name)); err2 == nil {
				path, err = p, nil
				break
			}
		}
	}
	if err != nil {
		return "", errNotInstalled
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), "LANG=C", "LC_ALL=C")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		line, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n")
		return stdout.String(), fmt.Errorf("%s: %s", name, cmp.Or(line, err.Error()))
	}
	return stdout.String(), nil
}

func (l *linux) path(p string) string { return filepath.Join(l.root, p) }

// read returns a file's contents, and "" if it doesn't exist.
func (l *linux) read(p string) (string, error) {
	b, err := os.ReadFile(l.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

func (l *linux) exists(p string) bool { _, err := os.Stat(l.path(p)); return err == nil }

// glob returns matching paths without the root prefix.
func (l *linux) glob(pattern string) []string {
	found, _ := filepath.Glob(l.path(pattern))
	for i := range found {
		found[i] = "/" + strings.TrimPrefix(strings.TrimPrefix(found[i], l.root), "/")
	}
	return found
}

func (l *linux) inContainer() bool {
	if l.exists("/run/systemd/container") || l.exists("/.dockerenv") || l.exists("/run/.containerenv") {
		return true
	}
	env, _ := l.read("/proc/1/environ")
	return strings.HasPrefix(env, "container=") || strings.Contains(env, "\x00container=")
}

const hostsJob = notApplicable("A container shares this setting with its host")

func lines(s string) []string { return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") }

// --- SSH --------------------------------------------------------------------

// sshActive reports whether this machine accepts SSH connections. A process
// in another namespace belongs to a container, with its own configuration.
func sshActive(ctx context.Context) bool {
	if out, _ := runCommand(ctx, "systemctl", "is-active", "ssh.service", "sshd.service", "ssh.socket", "sshd.socket"); slices.Contains(lines(out), "active") {
		return true
	}
	own, _ := os.Readlink("/proc/self/ns/pid")
	procs, _ := process.ProcessesWithContext(ctx)
	for _, p := range procs {
		if name, _ := p.NameWithContext(ctx); name == "sshd" {
			if ns, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", p.Pid)); err != nil || ns == own {
				return true
			}
		}
	}
	return false
}

// sshSettings are the SSH server's settings, by lower-case keyword.
type sshSettings struct {
	global  map[string]string
	matches []sshMatch
	// matchErr says why the Match blocks couldn't be read.
	matchErr error
}

// sshMatch is a Match block: settings for some of the connections only.
type sshMatch struct {
	when string // the conditions
	conf map[string]string
}

// ssh runs a check on the SSH server's global settings.
func (l *linux) ssh(fn func(conf map[string]string) ([]string, error)) check {
	return func(ctx context.Context) ([]string, error) {
		if !l.sshActive(ctx) {
			return nil, notApplicable("No SSH server is running")
		}
		s, err := l.sshConfig(ctx)
		if err != nil {
			return nil, err
		}
		return fn(s.global)
	}
}

// sshMatches is like ssh, but also reports what only applies in a Match
// block. Blocks that applies returns false for are left out.
func (l *linux) sshMatches(fn func(conf map[string]string) ([]string, error), applies func(when string) bool) check {
	return func(ctx context.Context) ([]string, error) {
		if !l.sshActive(ctx) {
			return nil, notApplicable("No SSH server is running")
		}
		s, err := l.sshConfig(ctx)
		if err != nil {
			return nil, err
		}
		out, err := fn(s.global)
		everywhere := slices.Clone(out)
		for _, m := range s.matches {
			if !applies(m.when) {
				continue
			}
			conf := maps.Clone(s.global)
			maps.Copy(conf, m.conf)
			found, ferr := fn(conf)
			err = cmp.Or(err, ferr)
			for _, f := range found {
				if !slices.Contains(everywhere, f) {
					out = append(out, f+" (Match "+m.when+")")
				}
			}
		}
		return out, cmp.Or(err, s.matchErr)
	}
}

// sshConfig asks sshd for its effective settings. That fails on some systems,
// for example while a socket-activated sshd isn't running, and then they are
// taken from the files. Match blocks always are, since sshd leaves them out.
func (l *linux) sshConfig(ctx context.Context) (*sshSettings, error) {
	s := &sshSettings{global: map[string]string{}}
	path := "/etc/ssh/sshd_config"
	if !l.exists(path) && l.exists("/usr/etc/ssh/sshd_config") { // openSUSE
		path = "/usr/etc/ssh/sshd_config"
	}
	s.matchErr = l.readSSHConfig(path, s, s.global, 0)
	if out, err := l.run(ctx, "sshd", "-T"); err == nil {
		conf := map[string]string{}
		for _, line := range lines(out) {
			if k, v, ok := strings.Cut(line, " "); ok {
				conf[strings.ToLower(k)] = v
			}
		}
		if conf["permitrootlogin"] != "" {
			s.global = conf
			return s, nil
		}
	}
	if s.matchErr != nil {
		return nil, s.matchErr
	}
	for k, v := range map[string]string{"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "kbdinteractiveauthentication": "yes", "permitemptypasswords": "no", "usepam": "no"} {
		if s.global[k] == "" {
			s.global[k] = v
		}
	}
	return s, nil
}

// readSSHConfig adds a file's settings to conf, and its Match blocks to s.
func (l *linux) readSSHConfig(path string, s *sshSettings, conf map[string]string, depth int) error {
	if depth > 16 {
		return errors.New("the SSH server's configuration includes too many files")
	}
	b, err := os.ReadFile(l.path(path))
	if err != nil {
		return fmt.Errorf("can't read %s", path)
	}
	for _, line := range lines(string(b)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		k, v := line, ""
		if i := strings.IndexAny(line, " \t="); i > 0 {
			k, v = line[:i], strings.Trim(line[i:], " \t=")
		}
		k = strings.ToLower(k)
		if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		switch k {
		case "match": // up to the next one, or the end of the file
			conf = map[string]string{}
			s.matches = append(s.matches, sshMatch{strings.Join(strings.Fields(v), " "), conf})
			continue
		case "include":
			for _, pattern := range strings.Fields(v) {
				pattern = strings.Trim(pattern, `"`)
				if !filepath.IsAbs(pattern) {
					pattern = "/etc/ssh/" + pattern
				}
				for _, f := range l.glob(pattern) {
					if err := l.readSSHConfig(f, s, conf, depth+1); err != nil {
						return err
					}
				}
			}
			continue
		case "challengeresponseauthentication":
			k = "kbdinteractiveauthentication"
		}
		if conf[k] == "" { // the first value counts
			conf[k] = strings.Trim(v, `"`)
		}
	}
	return nil
}

func anyMatch(string) bool { return true }

// matchesRoot reports whether a Match block can apply to root. Conditions
// other than the user and the group may be met by anyone.
func (l *linux) matchesRoot(when string) bool {
	f := strings.Fields(strings.ReplaceAll(when, "=", " "))
	for i := 0; i < len(f); i++ {
		var names []string
		switch strings.ToLower(f[i]) {
		case "all", "canonical", "final":
			continue // these have no value
		case "invalid-user":
			return false
		case "user":
			names = []string{"root"}
		case "group":
			names = l.rootGroups()
		}
		i++
		if i < len(f) && names != nil && !slices.ContainsFunc(names, func(n string) bool { return sshPattern(f[i], n) }) {
			return false
		}
	}
	return true
}

func (l *linux) rootGroups() []string {
	out := []string{"root"}
	text, _ := l.read("/etc/group")
	for _, line := range lines(text) {
		if f := strings.Split(line, ":"); len(f) == 4 && slices.Contains(strings.Split(f[3], ","), "root") {
			out = append(out, f[0])
		}
	}
	return out
}

// sshPattern reports whether a name matches a comma-separated list of
// patterns. One that starts with ! rules the name out.
func sshPattern(list, name string) (matched bool) {
	for _, p := range strings.Split(strings.Trim(list, `"`), ",") {
		p, not := strings.CutPrefix(p, "!")
		if ok, _ := filepath.Match(p, name); ok && not {
			return false
		} else if ok {
			matched = true
		}
	}
	return matched
}

func yes(conf map[string]string, key string) bool { return strings.EqualFold(conf[key], "yes") }

// passwordMethods returns the settings that let a password alone be enough to
// log in.
func passwordMethods(conf map[string]string) (out []string) {
	password := yes(conf, "passwordauthentication")
	kbd := yes(conf, "kbdinteractiveauthentication") && yes(conf, "usepam") // asks for the password through PAM
	if m := conf["authenticationmethods"]; m != "" && m != "any" {
		// Alternatives are separated by spaces, steps of one by commas.
		passwordOnly, kbdOnly := false, false
		for _, alt := range strings.Fields(m) {
			passwordOnly = passwordOnly || alt == "password"
			kbdOnly = kbdOnly || strings.HasPrefix(alt, "keyboard-interactive") && !strings.Contains(alt, ",")
		}
		password, kbd = password && passwordOnly, kbd && kbdOnly
	}
	if password {
		out = append(out, "PasswordAuthentication is yes")
	}
	if kbd {
		out = append(out, "KbdInteractiveAuthentication is yes")
	}
	return out
}

func sshPasswordLogin(conf map[string]string) ([]string, error) { return passwordMethods(conf), nil }

func (l *linux) sshRootPassword(conf map[string]string) ([]string, error) {
	if !yes(conf, "permitrootlogin") || len(passwordMethods(conf)) == 0 {
		return nil, nil
	}
	accounts, _ := l.accounts()
	for _, a := range accounts {
		if a.name == "root" && a.known && (strings.HasPrefix(a.hash, "!") || strings.HasPrefix(a.hash, "*")) {
			return nil, nil // there is no password to guess
		}
	}
	return []string{"PermitRootLogin is yes, and passwords are accepted"}, nil
}

func sshEmptyPasswords(conf map[string]string) ([]string, error) {
	if yes(conf, "permitemptypasswords") {
		return []string{"PermitEmptyPasswords is yes"}, nil
	}
	return nil, nil
}

var weakSSH = regexp.MustCompile(`-cbc(@|$)|^arcfour|^hmac-md5|-96(-|@|$)|^diffie-hellman-group1-sha1$|^diffie-hellman-group14-sha1$|^diffie-hellman-group-exchange-sha1$`)

func sshWeakCrypto(conf map[string]string) ([]string, error) {
	var out []string
	for _, x := range [][2]string{{"ciphers", "Cipher"}, {"macs", "MAC"}, {"kexalgorithms", "Key exchange"}} {
		v := conf[x[0]]
		if v == "" || strings.ContainsAny(v[:1], "+-^") {
			return out, errors.New("sshd doesn't say which algorithms it allows")
		}
		for _, a := range strings.Split(v, ",") {
			if weakSSH.MatchString(a) {
				out = append(out, x[1]+" "+a)
			}
		}
	}
	return out, nil
}

// --- accounts ---------------------------------------------------------------

type account struct {
	name, shell string
	uid         uint32
	hash        string
	known       bool // whether the hash could be read
}

func (l *linux) accounts() ([]account, error) {
	passwd, err := l.read("/etc/passwd")
	if err != nil || passwd == "" {
		return nil, errors.New("can't read /etc/passwd")
	}
	shadow, serr := l.read("/etc/shadow")
	if serr != nil {
		serr = errors.New("can't read /etc/shadow")
	}
	hashes := map[string]string{}
	for _, line := range lines(shadow) {
		if f := strings.Split(line, ":"); len(f) > 1 {
			hashes[f[0]] = f[1]
		}
	}
	var out []account
	for _, line := range lines(passwd) {
		f := strings.Split(line, ":")
		if len(f) < 7 || strings.HasPrefix(line, "#") {
			continue
		}
		uid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		a := account{name: f[0], shell: f[6], uid: uint32(uid), hash: f[1], known: true}
		if f[1] == "x" {
			a.hash, a.known = hashes[f[0]]
		}
		out = append(out, a)
	}
	return out, serr
}

func (l *linux) emptyPasswords() ([]string, error) {
	accounts, err := l.accounts()
	var out []string
	for _, a := range accounts {
		noLogin := strings.HasSuffix(a.shell, "/nologin") || strings.HasSuffix(a.shell, "/false") || strings.HasSuffix(a.shell, "/sync") ||
			strings.HasSuffix(a.shell, "/halt") || strings.HasSuffix(a.shell, "/shutdown")
		if a.known && a.hash == "" && !noLogin {
			out = append(out, a.name)
		}
	}
	return out, err
}

func (l *linux) extraRootAccounts() ([]string, error) {
	accounts, err := l.accounts()
	var out []string
	for _, a := range accounts {
		if a.uid == 0 && a.name != "root" {
			out = append(out, a.name)
		}
	}
	if len(accounts) > 0 {
		err = nil // the shadow file doesn't matter here
	}
	return out, err
}

var desHash = regexp.MustCompile(`^[./0-9A-Za-z]{13}$`)

func (l *linux) weakHashes() ([]string, error) {
	accounts, err := l.accounts()
	var out []string
	for _, a := range accounts {
		switch {
		case strings.HasPrefix(a.hash, "$1$"):
			out = append(out, a.name+" (MD5)")
		case desHash.MatchString(a.hash), strings.HasPrefix(a.hash, "_"):
			out = append(out, a.name+" (DES)")
		}
	}
	return out, err
}

func (l *linux) passwordlessSudo() ([]string, error) {
	hasSudo := l.exists("/etc/sudoers")
	doas := append(l.glob("/etc/doas.conf"), l.glob("/etc/doas.d/*.conf")...)
	if !hasSudo && len(doas) == 0 {
		return nil, notApplicable("Neither sudo nor doas is set up")
	}
	var out []string
	var err error
	if hasSudo {
		out, err = l.readSudoers("/etc/sudoers", 0)
	}
	for _, f := range doas {
		text, rerr := l.read(f)
		if rerr != nil {
			err = fmt.Errorf("can't read %s", f)
		}
		for _, line := range lines(text) {
			if who := doasNopass(line); who != "" {
				out = append(out, who+", in "+f)
			}
		}
	}
	return out, err
}

func (l *linux) readSudoers(path string, depth int) ([]string, error) {
	if depth > 16 {
		return nil, errors.New("sudoers includes too many files")
	}
	text, err := l.read(path)
	if err != nil {
		return nil, fmt.Errorf("can't read %s", path)
	}
	var out []string
	for _, line := range lines(strings.ReplaceAll(text, "\\\n", " ")) {
		line = strings.TrimSpace(line)
		if f := strings.Fields(line); len(f) >= 2 && slices.Contains([]string{"@include", "#include", "@includedir", "#includedir"}, f[0]) {
			target := strings.Trim(strings.TrimSpace(line[len(f[0]):]), `"`)
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(path), target)
			}
			files := []string{target}
			if strings.HasSuffix(f[0], "dir") {
				files = slices.DeleteFunc(l.glob(target+"/*"), func(p string) bool { // as sudo does
					return strings.Contains(filepath.Base(p), ".") || strings.HasSuffix(p, "~")
				})
			}
			for _, inc := range files {
				more, ierr := l.readSudoers(inc, depth+1)
				out = append(out, more...)
				err = cmp.Or(err, ierr)
			}
			continue
		}
		if who := sudoNopasswd(line); who != "" {
			out = append(out, who+", in "+path)
		}
	}
	return out, err
}

var (
	sudoTag     = regexp.MustCompile(`\b(NOPASSWD|PASSWD)\s*:`)
	sudoOther   = regexp.MustCompile(`^(\([^)]*\)|[A-Z_]+\s*:|[A-Z_]+=\S+)\s*`)
	sudoComment = regexp.MustCompile(`(^|\s)#([^0-9].*)?$`)
)

// sudoNopasswd returns who may run every command without a password according
// to one line of sudoers.
func sudoNopasswd(line string) string {
	line = strings.TrimSpace(sudoComment.ReplaceAllString(line, ""))
	if strings.HasPrefix(line, "Defaults") {
		scope, rest, _ := strings.Cut(line, " ")
		if !regexp.MustCompile(`(^|[\s,])!authenticate\b`).MatchString(rest) || strings.HasPrefix(scope, "Defaults!") || strings.HasPrefix(scope, "Defaults@") || strings.HasPrefix(scope, "Defaults>") {
			return ""
		}
		_, who, some := strings.Cut(scope, ":")
		if !some {
			return "everyone in sudoers (!authenticate)"
		}
		return sudoWho(who)
	}
	before, cmds, ok := strings.Cut(line, "=")
	if !ok || strings.Contains(before, "_Alias") {
		return ""
	}
	f := strings.Fields(before)
	if len(f) < 2 {
		return ""
	}
	who := strings.Join(f[:len(f)-1], " ") // the last one is the host
	tags := sudoTag.FindAllStringSubmatchIndex(cmds, -1)
	for i, t := range tags {
		if cmds[t[2]:t[3]] != "NOPASSWD" {
			continue
		}
		end := len(cmds)
		if i+1 < len(tags) {
			end = tags[i+1][0]
		}
		for _, c := range strings.Split(cmds[t[1]:end], ",") {
			c = strings.TrimSpace(c)
			for sudoOther.MatchString(c) {
				c = sudoOther.ReplaceAllString(c, "")
			}
			if first, _, _ := strings.Cut(c, " "); first == "ALL" {
				return sudoWho(who)
			}
		}
	}
	return ""
}

func sudoWho(who string) string {
	if who == "root" {
		return ""
	}
	if g, ok := strings.CutPrefix(who, "%"); ok {
		return "group " + g
	}
	return who
}

// doasNopass returns who may run every command as root without a password
// according to one line of doas.conf.
func doasNopass(line string) string {
	line, _, _ = strings.Cut(line, "#")
	line = regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(line, "")
	f := strings.Fields(line)
	if len(f) < 3 || f[0] != "permit" || !slices.Contains(f, "nopass") || slices.Contains(f, "cmd") {
		return ""
	}
	if i := slices.Index(f, "as"); i >= 0 && i+1 < len(f) && f[i+1] != "root" {
		return ""
	}
	for _, w := range f[1:] {
		if slices.Contains([]string{"nopass", "nolog", "persist", "keepenv", "setenv"}, w) {
			continue
		}
		if g, ok := strings.CutPrefix(w, ":"); ok {
			return "group " + g
		}
		return sudoWho(w)
	}
	return ""
}

// --- files ------------------------------------------------------------------

func (l *linux) userName(uid uint32) string {
	if l.users == nil {
		l.users = map[uint32]string{}
		accounts, _ := l.accounts()
		for _, a := range accounts {
			if _, ok := l.users[a.uid]; !ok {
				l.users[a.uid] = a.name
			}
		}
	}
	return cmp.Or(l.users[uid], fmt.Sprintf("user ID %d", uid))
}

// firstUserGroup is where the IDs of ordinary users' groups start. Groups
// below it belong to the system, such as Debian's staff.
const firstUserGroup = 1000

// changeable says how users other than root can change a file or directory,
// or returns "". Links are followed.
func (l *linux) changeable(p string) string {
	st, err := os.Stat(l.path(p))
	if err != nil || !(st.Mode().IsRegular() || st.IsDir()) { // e.g. a masked unit, which links to /dev/null
		return ""
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return ""
	case st.Mode()&0o002 != 0:
		return "can be changed by every user"
	case uint32(sys.Uid) != l.rootUID:
		return "belongs to " + l.userName(uint32(sys.Uid))
	case st.Mode()&0o020 != 0 && sys.Gid >= firstUserGroup && l.rootUID == 0:
		return fmt.Sprintf("can be changed by group ID %d", sys.Gid)
	}
	return ""
}

func (l *linux) sensitiveFiles() ([]string, error) {
	var out []string
	secret := []string{"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-"}
	secret = append(secret, l.glob("/etc/ssh/ssh_host_*_key")...)
	for _, p := range secret {
		if st, err := os.Stat(l.path(p)); err == nil && st.Mode()&0o004 != 0 {
			out = append(out, p+" can be read by every user")
		}
	}
	for _, p := range append(secret, "/etc/passwd", "/etc/group", "/etc/sudoers") {
		if why := l.changeable(p); why != "" {
			out = append(out, p+" "+why)
		}
	}
	return out, nil
}

func (l *linux) rootRunFiles() ([]string, error) {
	var out []string
	paths := []string{"/etc", "/etc/crontab", "/etc/profile", "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/rc.local", "/etc/environment",
		"/root", "/root/.bashrc", "/root/.profile", "/root/.bash_profile", "/root/.ssh", "/root/.ssh/authorized_keys",
		"/var/spool/cron/root", "/var/spool/cron/crontabs/root", "/usr/bin", "/usr/sbin"}
	for _, dir := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/periodic/*",
		"/etc/profile.d", "/etc/init.d", "/etc/local.d", "/etc/sudoers.d", "/etc/systemd/system", "/usr/local/bin", "/usr/local/sbin"} {
		paths = append(append(paths, l.glob(dir)...), l.glob(dir+"/*")...)
	}
	for _, p := range paths {
		if why := l.changeable(p); why != "" {
			out = append(out, p+" "+why)
		}
	}
	for _, unit := range l.glob("/etc/systemd/system/*.service") {
		text, _ := l.read(unit)
		for _, p := range rootCommands(text) {
			if why := l.changeable(p); why != "" {
				out = append(out, fmt.Sprintf("%s, run by %s, %s", p, filepath.Base(unit), why))
			}
		}
	}
	return out, nil
}

// rootCommands returns the programs a systemd service starts as root.
func rootCommands(unit string) (out []string) {
	asRoot := true
	type command struct {
		path string
		full bool // runs as root whatever User= says
	}
	var cmds []command
	for _, line := range lines(strings.ReplaceAll(unit, "\\\n", " ")) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case k == "User":
			asRoot = v == "" || v == "root" || v == "0"
		case k == "DynamicUser" && slices.Contains([]string{"yes", "true", "1", "on"}, strings.ToLower(v)):
			asRoot = false
		case strings.HasPrefix(k, "Exec"):
			bare := strings.TrimLeft(v, "-@:+!|")
			prefix := v[:len(v)-len(bare)]
			if f := strings.Fields(bare); len(f) > 0 {
				if p := strings.Trim(f[0], `"'`); filepath.IsAbs(p) {
					cmds = append(cmds, command{p, strings.ContainsAny(prefix, "+!")})
				}
			}
		}
	}
	for _, c := range cmds {
		if asRoot || c.full {
			out = append(out, c.path)
		}
	}
	return out
}

// Programs that hand over the rights they run with: see gtfobins.github.io.
var shellPrograms = regexp.MustCompile(`^((ba|da|a|z|fi|k|mk|c|tc|busybox-?)?sh|busybox|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|node|tclsh[0-9.]*|expect|` +
	`vi|vim(\..*)?|view|rvim|emacs|nano|ed|less|more|man|env|find|xargs|[gmn]?awk|sed|cp|mv|dd|cat|tee|install|chmod|chown|tar|zip|unzip|rsync|git|make|gdb|strace|` +
	`nmap|socat|nc|ncat|docker|podman|nice|ionice|timeout|time|watch|nohup|stdbuf|setarch|taskset|unshare|nsenter|chroot|systemctl|tmux)$`)

func (l *linux) setuidShells() ([]string, error) {
	var out []string
	var failed error
	seen := map[string]bool{}
	scan := func(dir string, match func(name string) bool) {
		real, err := filepath.EvalSymlinks(l.path(dir)) // /bin is often a link to /usr/bin
		if err != nil || seen[real] {
			return
		}
		seen[real] = true
		entries, err := os.ReadDir(real)
		if err != nil {
			failed = fmt.Errorf("can't read %s", dir)
			return
		}
		for _, e := range entries {
			if !e.Type().IsRegular() || !match(e.Name()) {
				continue
			}
			st, err := e.Info()
			if err != nil || st.Mode()&os.ModeSetuid == 0 {
				continue
			}
			if sys, ok := st.Sys().(*syscall.Stat_t); ok && uint32(sys.Uid) == l.rootUID {
				out = append(out, filepath.Join(dir, e.Name()))
			}
		}
	}
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin"} {
		scan(dir, shellPrograms.MatchString)
	}
	// Nothing in a temporary directory should be setuid root, whatever its name.
	for _, dir := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		scan(dir, func(string) bool { return true })
	}
	return out, failed
}

func (l *linux) sharedDirectories() ([]string, error) {
	var out []string
	for _, p := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if st, err := os.Stat(l.path(p)); err == nil && st.Mode()&0o002 != 0 && st.Mode()&os.ModeSticky == 0 {
			out = append(out, p+" has no sticky bit")
		}
	}
	return out, nil
}

func (l *linux) dockerSocket() ([]string, error) {
	st, err := os.Stat(l.path("/var/run/docker.sock"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, notApplicable("Docker isn't running")
	}
	if err != nil {
		return nil, errors.New("can't read the permissions of /var/run/docker.sock")
	}
	if st.Mode()&0o002 != 0 {
		return []string{"/var/run/docker.sock can be used by every user"}, nil
	}
	return nil, nil
}

// --- system -----------------------------------------------------------------

func (l *linux) kernelProtections() ([]string, error) {
	if l.container {
		return nil, hostsJob
	}
	var out []string
	read := 0
	for _, s := range []struct {
		name string
		bad  []string
		why  string
	}{
		{"kernel.randomize_va_space", []string{"0", "1"}, "memory addresses aren't fully randomized"},
		{"fs.protected_symlinks", []string{"0"}, "links in shared directories can mislead other users' programs"},
		{"fs.protected_hardlinks", []string{"0"}, "users can create hard links to files they can't access"},
		{"fs.suid_dumpable", []string{"1"}, "memory of setuid programs can be dumped"},
		{"kernel.unprivileged_bpf_disabled", []string{"0"}, "every user can load BPF programs"},
		{"net.ipv4.tcp_syncookies", []string{"0"}, "no protection against SYN floods"},
		{"net.ipv4.conf.all.accept_source_route", []string{"1"}, "senders can choose the route of packets"},
	} {
		v, err := l.read("/proc/sys/" + strings.ReplaceAll(s.name, ".", "/"))
		if v = strings.TrimSpace(v); err != nil || v == "" {
			continue // not in this kernel
		}
		read++
		if slices.Contains(s.bad, v) {
			out = append(out, fmt.Sprintf("%s = %s: %s", s.name, v, s.why))
		}
	}
	if read == 0 {
		return nil, errors.New("can't read the kernel settings")
	}
	return out, nil
}

// distro returns the IDs of the distribution and of those it is based on.
func (l *linux) distro() (ids []string) {
	text, _ := l.read("/etc/os-release")
	for _, line := range lines(text) {
		if k, v, _ := strings.Cut(line, "="); k == "ID" || k == "ID_LIKE" {
			ids = append(ids, strings.Fields(strings.Trim(strings.TrimSpace(v), `"'`))...)
		}
	}
	return ids
}

func (l *linux) mandatoryAccessControl() ([]string, error) {
	if l.container {
		return nil, hostsJob
	}
	enforce, _ := l.read("/sys/fs/selinux/enforce")
	apparmor, _ := l.read("/sys/module/apparmor/parameters/enabled")
	enforce, apparmor = strings.TrimSpace(enforce), strings.TrimSpace(apparmor)
	if enforce == "1" || apparmor == "Y" {
		return nil, nil
	}
	if enforce == "0" {
		return []string{"SELinux is permissive: it logs violations but doesn't prevent them"}, nil
	}
	ids := l.distro()
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(ids, n) })
	}
	switch {
	case has("raspbian"):
	case has("fedora", "rhel", "centos"):
		return []string{"SELinux is disabled"}, nil
	case has("debian", "ubuntu", "suse", "opensuse"):
		return []string{"AppArmor is disabled"}, nil
	}
	return nil, notApplicable("This distribution doesn't turn on either by default")
}

func (l *linux) secureBoot() ([]string, error) {
	if l.container {
		return nil, hostsJob
	}
	if !l.exists("/sys/firmware/efi") {
		return nil, notApplicable("The machine doesn't start through UEFI")
	}
	for _, p := range l.glob("/sys/firmware/efi/efivars/SecureBoot-*") {
		// Four bytes of attributes, then the value.
		if v, err := l.read(p); err == nil && len(v) == 5 {
			if v[4] == 1 {
				return nil, nil
			}
			return []string{"Secure Boot is off"}, nil
		}
	}
	return nil, errors.New("the firmware doesn't say whether Secure Boot is on")
}

// --- package signatures -----------------------------------------------------

func (l *linux) unsignedPackages(ctx context.Context) ([]string, error) {
	apt, dnf := l.exists("/etc/apt"), l.exists("/etc/yum.repos.d")
	if !apt && !dnf {
		if l.exists("/etc/apk") {
			return nil, notApplicable("apk always checks signatures")
		}
		return nil, notApplicable("No supported package manager")
	}
	var out []string
	var failed error
	read := func(p string) string {
		s, err := l.read(p)
		if err != nil {
			failed = fmt.Errorf("can't read %s", p)
		}
		return s
	}
	if apt {
		dump, err := l.run(ctx, "apt-config", "dump")
		if err != nil && !errors.Is(err, errNotInstalled) {
			failed = err
		}
		out = append(out, aptUnsafeOptions(dump)...)
		for _, p := range append([]string{"/etc/apt/sources.list"}, l.glob("/etc/apt/sources.list.d/*.list")...) {
			out = append(out, aptListTrusted(read(p), p)...)
		}
		for _, p := range l.glob("/etc/apt/sources.list.d/*.sources") {
			out = append(out, aptSourcesTrusted(read(p), p)...)
		}
	}
	if dnf {
		unsignedByDefault := true // unless the configuration says otherwise
		for _, p := range append(l.dnfDropIns(), "/etc/yum.conf", "/etc/dnf/dnf.conf") {
			for _, s := range parseINI(read(p)) {
				if v, ok := gpgcheck(s.values); ok && s.name == "main" {
					unsignedByDefault = !v
				}
			}
		}
		for _, p := range l.glob("/etc/yum.repos.d/*.repo") {
			for _, s := range parseINI(read(p)) {
				if v, ok := boolValue(s.values["enabled"]); s.name == "main" || ok && !v || localSource(s.values["baseurl"]) {
					continue
				}
				if v, ok := gpgcheck(s.values); ok && !v || !ok && unsignedByDefault {
					out = append(out, fmt.Sprintf("Repository %s, in %s", s.name, p))
				}
			}
		}
	}
	return out, failed
}

// dnfDropIns returns dnf5's additional configuration files in the order they
// are read, which is by name. One in /etc replaces its namesake in /usr. The
// main configuration file is read after them.
func (l *linux) dnfDropIns() []string {
	byName := map[string]string{}
	for _, dir := range []string{"/usr/share/dnf5/libdnf.conf.d", "/etc/dnf/libdnf5.conf.d"} {
		for _, p := range l.glob(dir + "/*.conf") {
			byName[filepath.Base(p)] = p
		}
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		out = append(out, byName[name])
	}
	return out
}

var aptUnsafe = []string{"APT::Get::AllowUnauthenticated", "Acquire::AllowInsecureRepositories", "Acquire::AllowWeakRepositories", "Acquire::AllowDowngradeToInsecureRepositories"}

func aptUnsafeOptions(dump string) (out []string) {
	for _, line := range lines(dump) {
		k, v, _ := strings.Cut(strings.TrimSuffix(strings.TrimSpace(line), ";"), " ")
		i := slices.IndexFunc(aptUnsafe, func(o string) bool { return strings.EqualFold(o, k) })
		if on, _ := boolValue(strings.Trim(v, `"`)); i >= 0 && on {
			out = append(out, "apt option "+aptUnsafe[i])
		}
	}
	return out
}

func boolValue(s string) (value, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "yes", "true", "on", "with", "enable", "enabled":
		return true, true
	case "0", "no", "false", "off", "without", "disable", "disabled":
		return false, true
	}
	return false, false
}

// localSource reports whether a repository is on this machine, where nobody
// on the network can tamper with it.
func localSource(uri string) bool {
	scheme, _, _ := strings.Cut(strings.TrimSpace(uri), ":")
	return slices.Contains([]string{"file", "copy", "cdrom"}, strings.ToLower(scheme))
}

// cleanURI removes passwords, which private repositories have in the address.
func cleanURI(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return "with an unreadable address"
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

var aptListLine = regexp.MustCompile(`^deb(?:-src)?\s+\[([^\]]*)\]\s+(\S+)`)

func aptListTrusted(text, path string) (out []string) {
	for _, line := range lines(text) {
		m := aptListLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || localSource(m[2]) {
			continue
		}
		for _, o := range strings.Fields(m[1]) {
			k, v, _ := strings.Cut(o, "=")
			if on, _ := boolValue(v); on && (strings.EqualFold(k, "trusted") || strings.EqualFold(k, "allow-insecure")) {
				out = append(out, fmt.Sprintf("Repository %s, in %s", cleanURI(m[2]), path))
			}
		}
	}
	return out
}

func aptSourcesTrusted(text, path string) (out []string) {
	fields, last := map[string]string{}, ""
	flush := func() {
		enabled, set := boolValue(fields["enabled"])
		trusted, _ := boolValue(fields["trusted"])
		insecure, _ := boolValue(fields["allow-insecure"])
		if (trusted || insecure) && (enabled || !set) {
			for _, u := range strings.Fields(fields["uris"]) {
				if !localSource(u) {
					out = append(out, fmt.Sprintf("Repository %s, in %s", cleanURI(u), path))
				}
			}
		}
		fields, last = map[string]string{}, ""
	}
	for _, line := range lines(text) {
		switch {
		case strings.HasPrefix(line, "#"):
		case strings.TrimSpace(line) == "":
			flush()
		case line[0] == ' ' || line[0] == '\t':
			fields[last] += " " + strings.TrimSpace(line)
		default:
			k, v, _ := strings.Cut(line, ":")
			last = strings.ToLower(strings.TrimSpace(k))
			fields[last] = strings.TrimSpace(v)
		}
	}
	flush()
	return out
}

type iniSection struct {
	name   string
	values map[string]string
}

func parseINI(text string) (out []iniSection) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			out = append(out, iniSection{line[1 : len(line)-1], map[string]string{}})
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && len(out) > 0 {
			out[len(out)-1].values[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

func gpgcheck(values map[string]string) (on, set bool) {
	for _, k := range []string{"gpgcheck", "pkg_gpgcheck"} { // the second is dnf5's name
		if v, ok := boolValue(values[k]); ok {
			return v, true
		}
	}
	return false, false
}
