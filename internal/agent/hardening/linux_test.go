//go:build !windows

package hardening

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ranium/internal/proto"
)

// fake returns a machine whose files are the given ones and whose commands
// print the given output. A missing command isn't installed.
func fake(t *testing.T, files, commands map[string]string) *linux {
	t.Helper()
	l := &linux{root: t.TempDir(), rootUID: uint32(os.Getuid()), sshActive: func(context.Context) bool { return true }}
	l.run = func(_ context.Context, name string, args ...string) (string, error) {
		out, ok := commands[strings.Join(append([]string{name}, args...), " ")]
		if !ok {
			return "", errNotInstalled
		}
		if msg, bad := strings.CutPrefix(out, "ERROR "); bad {
			return "", errors.New(msg)
		}
		return out, nil
	}
	for p, text := range files {
		if err := os.MkdirAll(filepath.Dir(l.path(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(l.path(p), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func (l *linux) result(id string) proto.CheckResult {
	return runCheck(context.Background(), id, l.checks()[id])
}

func want(t *testing.T, r proto.CheckResult, status string, evidence ...string) {
	t.Helper()
	if r.Status != status || !slices.Equal(r.Evidence, evidence) {
		t.Errorf("%s: got %s %q (%s), want %s %q", r.ID, r.Status, r.Evidence, r.Detail, status, evidence)
	}
}

func chmod(t *testing.T, l *linux, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(l.path(p), mode); err != nil {
		t.Fatal(err)
	}
}

const passwd = "root:x:0:0:root:/root:/bin/bash\njosh:x:1000:1000::/home/josh:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n"

func TestSSH(t *testing.T) {
	sshd := func(conf string) map[string]string { return map[string]string{"sshd -T": conf} }
	shadow := map[string]string{"/etc/passwd": passwd, "/etc/shadow": "root:$y$abc:1::::::\n", "/etc/ssh/sshd_config": ""}
	locked := map[string]string{"/etc/passwd": passwd, "/etc/shadow": "root:*:1::::::\n", "/etc/ssh/sshd_config": ""}
	const open = "permitrootlogin yes\npasswordauthentication yes\nkbdinteractiveauthentication no\nusepam yes\npermitemptypasswords yes\n" +
		"ciphers aes256-gcm@openssh.com,aes128-cbc\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1\n"

	l := fake(t, shadow, sshd(open))
	want(t, l.result("ssh-root-password"), proto.CheckFail, "PermitRootLogin is yes, and passwords are accepted")
	want(t, l.result("ssh-password-login"), proto.CheckFail, "PasswordAuthentication is yes")
	want(t, l.result("ssh-empty-passwords"), proto.CheckFail, "PermitEmptyPasswords is yes")
	want(t, l.result("ssh-weak-crypto"), proto.CheckFail, "Cipher aes128-cbc", "Key exchange diffie-hellman-group14-sha1")
	want(t, fake(t, locked, sshd(open)).result("ssh-root-password"), proto.CheckPass)

	keys := strings.ReplaceAll(open, "passwordauthentication yes", "passwordauthentication no")
	l = fake(t, shadow, sshd(keys))
	want(t, l.result("ssh-root-password"), proto.CheckPass)
	want(t, l.result("ssh-password-login"), proto.CheckPass)
	l = fake(t, shadow, sshd(strings.ReplaceAll(keys, "kbdinteractiveauthentication no", "kbdinteractiveauthentication yes")))
	want(t, l.result("ssh-password-login"), proto.CheckFail, "KbdInteractiveAuthentication is yes")
	// A second factor makes the password alone useless.
	want(t, fake(t, shadow, sshd(open+"authenticationmethods publickey,password publickey,keyboard-interactive\n")).result("ssh-password-login"), proto.CheckPass)

	l.sshActive = func(context.Context) bool { return false }
	want(t, l.result("ssh-password-login"), proto.CheckNA)
}

func TestSSHConfigFiles(t *testing.T) {
	l := fake(t, map[string]string{
		"/etc/passwd":                       passwd,
		"/etc/ssh/sshd_config":              "Include /etc/ssh/sshd_config.d/*.conf\n# PermitRootLogin no\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM yes\nMatch User x\n  PermitEmptyPasswords yes\n",
		"/etc/ssh/sshd_config.d/10-a.conf":  "PasswordAuthentication no # keys\nChallengeResponseAuthentication=no\nMatch all\nPermitRootLogin no\n",
		"/etc/ssh/sshd_config.d/20-b.conf":  "PasswordAuthentication yes\n",
		"/etc/ssh/sshd_config.d/ignored.cf": "PermitEmptyPasswords yes\n",
	}, map[string]string{"sshd -T": "ERROR Missing privilege separation directory: /run/sshd"})
	s, err := l.sshConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	conf := s.global
	if conf["passwordauthentication"] != "no" || conf["permitrootlogin"] != "yes" || conf["kbdinteractiveauthentication"] != "no" {
		t.Fatalf("got %v", conf)
	}
	want(t, l.result("ssh-empty-passwords"), proto.CheckFail, "PermitEmptyPasswords is yes (Match User x)")
	want(t, l.result("ssh-weak-crypto"), proto.CheckUnknown) // the defaults aren't in the files
	want(t, fake(t, nil, nil).result("ssh-password-login"), proto.CheckUnknown)
}

func TestSSHMatch(t *testing.T) {
	const keysOnly = "permitrootlogin yes\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\npermitemptypasswords no\n"
	files := func(conf string) map[string]string {
		return map[string]string{"/etc/passwd": passwd, "/etc/shadow": "root:$y$abc:1::::::\n", "/etc/group": "root:x:0:\nadm:x:4:josh,root\n", "/etc/ssh/sshd_config": conf}
	}
	const password, root = "PasswordAuthentication is yes", "PermitRootLogin is yes, and passwords are accepted"
	for _, c := range []struct {
		when     string
		password bool // the block lets someone log in with a password
		root     bool // that may be root
	}{
		{"User bob", true, false},
		{"User *,!root", true, false},
		{"user r*", true, true},
		{"Group sftp", true, false},
		{"Group adm", true, true},
		{"Address 10.0.0.0/8", true, true},
		{"Address 10.0.0.0/8 User bob", true, false},
		{"all", true, true},
	} {
		// The same whether sshd answers or only the files can be read.
		for _, commands := range []map[string]string{{"sshd -T": keysOnly}, nil} {
			l := fake(t, files(keysOnly+"Match "+c.when+" # why\n\tPasswordAuthentication yes\nMatch User other\n\tX11Forwarding no\n"), commands)
			want(t, l.result("ssh-password-login"), proto.CheckFail, password+" (Match "+c.when+")")
			if c.root {
				want(t, l.result("ssh-root-password"), proto.CheckFail, root+" (Match "+c.when+")")
			} else {
				want(t, l.result("ssh-root-password"), proto.CheckPass)
			}
		}
	}
	// What applies to everyone isn't repeated for each block.
	l := fake(t, files("Match User bob\n X11Forwarding no\n"), map[string]string{"sshd -T": strings.ReplaceAll(keysOnly, "passwordauthentication no", "passwordauthentication yes")})
	want(t, l.result("ssh-password-login"), proto.CheckFail, password)
	// Without the files, there may be blocks that sshd doesn't mention.
	want(t, fake(t, nil, map[string]string{"sshd -T": keysOnly}).result("ssh-password-login"), proto.CheckUnknown)
}

func TestAccounts(t *testing.T) {
	l := fake(t, map[string]string{
		"/etc/passwd": passwd + "toor:x:0:0::/root:/bin/sh\nold:abJnggxhB/yWI:1001:1001::/:/bin/sh\n",
		"/etc/shadow": "root:!$1$locked:1::::::\njosh::1::::::\ndaemon::1::::::\ntoor:$1$x$y:1::::::\n",
	}, nil)
	want(t, l.result("empty-passwords"), proto.CheckFail, "josh")
	want(t, l.result("extra-root-accounts"), proto.CheckFail, "toor")
	want(t, l.result("weak-password-hashes"), proto.CheckFail, "old (DES)", "toor (MD5)")
	if os.Getuid() != 0 { // root can read it anyway
		chmod(t, l, "/etc/shadow", 0)
		want(t, l.result("empty-passwords"), proto.CheckUnknown)
	}
}

func TestSudoers(t *testing.T) {
	for line, who := range map[string]string{
		"josh ALL=(ALL) NOPASSWD:ALL":                       "josh",
		"josh ALL=(ALL:ALL) NOPASSWD: SETENV: ALL":          "josh",
		"%wheel ALL=(ALL) NOPASSWD: ALL # comment":          "group wheel",
		"%wheel ALL=(ALL) ALL":                              "",
		"josh ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL":     "",
		"josh ALL=(ALL) NOPASSWD: /bin/ls, (root) ALL":      "josh",
		"josh ALL=(ALL) PASSWD: /bin/ls, NOPASSWD: /bin/id": "",
		"# josh ALL=(ALL) NOPASSWD:ALL":                     "",
		"#1001 ALL=(ALL) NOPASSWD:ALL":                      "#1001",
		"a, b ALL=(ALL) NOPASSWD:ALL":                       "a, b",
		"root ALL=(ALL) NOPASSWD:ALL":                       "",
		"Defaults !authenticate":                            "everyone in sudoers (!authenticate)",
		"Defaults:josh !authenticate":                       "josh",
		"Defaults env_reset, !requiretty":                   "",
		"Cmnd_Alias X = /bin/a":                             "",
	} {
		if got := sudoNopasswd(line); got != who {
			t.Errorf("%q: got %q, want %q", line, got, who)
		}
	}
	for line, who := range map[string]string{
		"permit nopass :wheel":                            "group wheel",
		"permit nopass keepenv setenv { PATH=/bin } josh": "josh",
		"permit nopass josh as root":                      "josh",
		"permit nopass josh as www":                       "",
		"permit nopass josh cmd reboot":                   "",
		"permit persist :wheel":                           "",
		"#permit nopass josh":                             "",
	} {
		if got := doasNopass(line); got != who {
			t.Errorf("%q: got %q, want %q", line, got, who)
		}
	}
	l := fake(t, map[string]string{
		"/etc/sudoers":             "root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n",
		"/etc/sudoers.d/90-cloud":  "ubuntu ALL=(ALL) \\\n  NOPASSWD:ALL\n",
		"/etc/sudoers.d/skip.save": "josh ALL=(ALL) NOPASSWD:ALL\n",
	}, nil)
	want(t, l.result("passwordless-sudo"), proto.CheckFail, "ubuntu, in /etc/sudoers.d/90-cloud")
	want(t, fake(t, nil, nil).result("passwordless-sudo"), proto.CheckNA)
}

func TestFiles(t *testing.T) {
	l := fake(t, map[string]string{
		"/etc/passwd": passwd, "/etc/shadow": "", "/etc/ssh/ssh_host_rsa_key": "", "/etc/cron.d/job": "", "/usr/bin/python3.12": "", "/usr/bin/passwd": "", "/tmp/x": "", "/var/run/docker.sock": "",
		"/opt/app": "", "/opt/b": "", "/etc/systemd/system/app.service": "[Service]\nExecStart=-/opt/app --x\n", "/etc/systemd/system/b.service": "[Service]\nExecStart=/opt/b\nUser=b\n",
	}, nil)
	for _, id := range []string{"sensitive-file-access", "root-run-files", "setuid-shells", "shared-directories", "docker-socket"} {
		want(t, l.result(id), proto.CheckPass)
	}
	if err := os.Symlink("/dev/null", l.path("/etc/systemd/system/masked.service")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", l.path("/bin")); err != nil {
		t.Fatal(err)
	}
	want(t, l.result("root-run-files"), proto.CheckPass)
	chmod(t, l, "/etc/shadow", 0o644)
	chmod(t, l, "/etc/ssh/ssh_host_rsa_key", 0o666)
	chmod(t, l, "/etc/cron.d/job", 0o666)
	chmod(t, l, "/opt/app", 0o777)
	chmod(t, l, "/opt/b", 0o777)
	chmod(t, l, "/usr/bin/python3.12", 0o755|os.ModeSetuid)
	chmod(t, l, "/usr/bin/passwd", 0o755|os.ModeSetuid)
	chmod(t, l, "/tmp/x", 0o755|os.ModeSetuid)
	chmod(t, l, "/tmp", 0o777)
	chmod(t, l, "/var/run/docker.sock", 0o666)
	want(t, l.result("sensitive-file-access"), proto.CheckFail, "/etc/shadow can be read by every user", "/etc/ssh/ssh_host_rsa_key can be changed by every user", "/etc/ssh/ssh_host_rsa_key can be read by every user")
	want(t, l.result("root-run-files"), proto.CheckFail, "/etc/cron.d/job can be changed by every user", "/opt/app, run by app.service, can be changed by every user")
	want(t, l.result("setuid-shells"), proto.CheckFail, "/tmp/x", "/usr/bin/python3.12")
	want(t, l.result("shared-directories"), proto.CheckFail, "/tmp has no sticky bit")
	want(t, l.result("docker-socket"), proto.CheckFail, "/var/run/docker.sock can be used by every user")
	chmod(t, l, "/tmp", 0o777|os.ModeSticky)
	want(t, l.result("shared-directories"), proto.CheckPass)

	l.rootUID++ // now everything belongs to somebody else
	l.users = map[uint32]string{uint32(os.Getuid()): "josh"}
	if r := l.result("root-run-files"); !slices.Contains(r.Evidence, "/etc/systemd/system/app.service belongs to josh") {
		t.Errorf("got %q", r.Evidence)
	}
}

const (
	nftUfw = "table ip filter {\n\tchain ufw-user {\n\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tcounter packets 5 bytes 10 jump ufw-user\n\t}\n}\ntable ip6 filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
	// firewalld keeps the policy at accept and rejects at the end.
	nftFirewalld = "table inet firewalld {\n\tset x {\n\t\ttype ipv4_addr\n\t}\n\n\tchain filter_INPUT {\n\t\ttype filter hook input priority filter + 10; policy accept;\n\t\tct state { established, related } accept\n\t\tiifname \"lo\" accept\n\t\tjump filter_INPUT_ZONES\n\t\tct state invalid drop\n\t\treject with icmpx admin-prohibited\n\t}\n\n\tchain filter_INPUT_ZONES {\n\t\tiifname \"eth0\" goto filter_IN_public\n\t\tgoto filter_IN_public\n\t}\n\n\tchain filter_IN_public {\n\t\ttcp dport 22 accept\n\t}\n}\n"
	// Docker filters forwarded packets only, and fail2ban single addresses.
	nftOpen = "table ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 jump f2b\n\t}\n\n\tchain f2b {\n\t\tip saddr 192.0.2.1 drop\n\t}\n}\n"
)

func TestFirewall(t *testing.T) {
	const v4, v6 = "Incoming IPv4 connections are allowed by default", "Incoming IPv6 connections are allowed by default"
	const list = "nft list ruleset"
	global := map[string]string{"/proc/net/if_inet6": "20010db8000000000000000000000001 02 40 00 80 eth0\n"}
	legacy := map[string]string{"/proc/net/ip_tables_names": "filter\n"}
	for _, c := range []struct {
		name            string
		files, commands map[string]string
		status          string
		evidence        []string
	}{
		{"ufw", global, map[string]string{list: nftUfw}, proto.CheckPass, nil},
		{"firewalld", global, map[string]string{list: nftFirewalld}, proto.CheckPass, nil},
		{"trusted zone", nil, map[string]string{list: strings.ReplaceAll(nftFirewalld, "tcp dport 22 accept", "accept")}, proto.CheckFail, []string{v4}},
		{"open", global, map[string]string{list: nftOpen}, proto.CheckFail, []string{v4, v6}},
		{"no rules", nil, map[string]string{list: ""}, proto.CheckFail, []string{v4}},
		{"IPv4 only", global, map[string]string{list: nftUfw[:strings.Index(nftUfw, "table ip6")]}, proto.CheckFail, []string{v6}},
		{"IPv4 only, without IPv6", nil, map[string]string{list: nftUfw[:strings.Index(nftUfw, "table ip6")]}, proto.CheckPass, nil},
		{"legacy", legacy, map[string]string{list: "", "iptables-legacy -S": "-P INPUT DROP\n"}, proto.CheckPass, nil},
		{"iptables", nil, map[string]string{"iptables -S": "-P INPUT ACCEPT\n-A INPUT -p tcp -j ACCEPT\n-A INPUT -m comment --comment \"the rest\" -j REJECT --reject-with icmp-host-prohibited\n"}, proto.CheckPass, nil},
		{"iptables open", nil, map[string]string{"iptables -S": "-P INPUT ACCEPT\n-A INPUT -s 1.2.3.4/32 -j DROP\n"}, proto.CheckFail, []string{v4}},
		{"nothing installed", nil, nil, proto.CheckFail, []string{"Neither nftables nor iptables is installed"}},
		{"not allowed", nil, map[string]string{list: "ERROR nft: Operation not permitted"}, proto.CheckUnknown, nil},
	} {
		t.Run(c.name, func(t *testing.T) { want(t, fake(t, c.files, c.commands).result("firewall"), c.status, c.evidence...) })
	}
}

func TestSystem(t *testing.T) {
	l := fake(t, map[string]string{
		"/etc/os-release":                     "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n",
		"/proc/sys/kernel/randomize_va_space": "0\n", "/proc/sys/fs/suid_dumpable": "2\n",
		"/sys/firmware/efi/efivars/SecureBoot-8be4": "\x06\x00\x00\x00\x00",
	}, nil)
	want(t, l.result("kernel-protections"), proto.CheckFail, "kernel.randomize_va_space = 0: memory addresses aren't fully randomized")
	want(t, l.result("mandatory-access-control"), proto.CheckFail, "SELinux is disabled")
	want(t, l.result("secure-boot"), proto.CheckFail, "Secure Boot is off")
	l.container = true
	for _, id := range []string{"kernel-protections", "mandatory-access-control", "secure-boot"} {
		want(t, l.result(id), proto.CheckNA)
	}
	ok := fake(t, map[string]string{"/etc/os-release": "ID=ubuntu\n", "/sys/module/apparmor/parameters/enabled": "Y\n", "/sys/firmware/efi/efivars/SecureBoot-8be4": "\x06\x00\x00\x00\x01"}, nil)
	want(t, ok.result("mandatory-access-control"), proto.CheckPass)
	want(t, ok.result("secure-boot"), proto.CheckPass)
	want(t, ok.result("kernel-protections"), proto.CheckUnknown)
	want(t, fake(t, map[string]string{"/etc/os-release": "ID=alpine\n"}, nil).result("mandatory-access-control"), proto.CheckNA)
}

func TestUnsignedPackages(t *testing.T) {
	apt := fake(t, map[string]string{
		"/etc/apt/sources.list":               "deb [arch=amd64 trusted=yes] https://user:secret@deb.example.com/x stable main\n#deb [trusted=yes] http://off y z\ndeb [signed-by=/k] http://ok y z\ndeb [trusted=yes] file:/srv/repo ./\n",
		"/etc/apt/sources.list.d/a.sources":   "Types: deb\nURIs: http://one\n http://two\nTrusted: yes\n\nEnabled: no\nURIs: http://off\nTrusted: yes\n",
		"/etc/apt/sources.list.d/old.list.sv": "deb [trusted=yes] http://ignored y z\n",
	}, map[string]string{"apt-config dump": "APT::Get::AllowUnauthenticated \"true\";\nAcquire::AllowInsecureRepositories \"0\";\n"})
	want(t, apt.result("unsigned-packages"), proto.CheckFail, "Repository http://one, in /etc/apt/sources.list.d/a.sources", "Repository http://two, in /etc/apt/sources.list.d/a.sources",
		"Repository https://deb.example.com/x, in /etc/apt/sources.list", "apt option APT::Get::AllowUnauthenticated")
	dnf := fake(t, map[string]string{
		"/etc/dnf/dnf.conf":        "[main]\ngpgcheck=False\n",
		"/etc/yum.repos.d/a.repo":  "[good]\ngpgcheck=1\n[inherits]\nbaseurl=http://x\n[off]\nenabled=0\n[local]\nbaseurl=file:///srv\n",
		"/etc/yum.repos.d/b.repo":  "; x\n[bad]\nenabled=1\ngpgcheck = 0\n",
		"/etc/yum.repos.d/c.repo~": "[ignored]\ngpgcheck=0\n",
	}, nil)
	want(t, dnf.result("unsigned-packages"), proto.CheckFail, "Repository bad, in /etc/yum.repos.d/b.repo", "Repository inherits, in /etc/yum.repos.d/a.repo")
	// Signatures aren't checked unless something turns that on.
	repo := "[x]\nbaseurl=http://x\n"
	const unsigned = "Repository x, in /etc/yum.repos.d/x.repo"
	want(t, fake(t, map[string]string{"/etc/yum.repos.d/x.repo": repo}, nil).result("unsigned-packages"), proto.CheckFail, unsigned)
	want(t, fake(t, map[string]string{"/etc/yum.repos.d/x.repo": repo, "/etc/dnf/dnf.conf": "[main]\nbest=True\n"}, nil).result("unsigned-packages"), proto.CheckFail, unsigned)
	want(t, fake(t, map[string]string{"/etc/yum.repos.d/x.repo": repo, "/etc/dnf/dnf.conf": "[main]\ngpgcheck=1\n"}, nil).result("unsigned-packages"), proto.CheckPass)
	dropIns := map[string]string{"/etc/yum.repos.d/x.repo": repo, "/usr/share/dnf5/libdnf.conf.d/20-a.conf": "[main]\npkg_gpgcheck=1\n", "/etc/dnf/dnf.conf": "[main]\n"}
	want(t, fake(t, dropIns, nil).result("unsigned-packages"), proto.CheckPass)
	dropIns["/etc/dnf/libdnf5.conf.d/20-a.conf"] = "[main]\npkg_gpgcheck=0\n"
	want(t, fake(t, dropIns, nil).result("unsigned-packages"), proto.CheckFail, unsigned)
	want(t, fake(t, map[string]string{"/etc/apk/world": ""}, nil).result("unsigned-packages"), proto.CheckNA)
}
