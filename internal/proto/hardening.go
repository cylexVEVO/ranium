package proto

// HardeningVersion is what an agent reports in SystemInfo.Hardening when it
// runs the configuration checks below.
const HardeningVersion = 1

// Outcomes of a configuration check.
const (
	CheckPass    = "pass"
	CheckFail    = "fail"
	CheckNA      = "na"      // doesn't apply to this endpoint; Detail says why
	CheckUnknown = "unknown" // couldn't be determined; Detail says why
)

// Limits on a hardening report. The agent keeps to them and the server
// enforces them.
const (
	MaxCheckResults  = 100
	MaxCheckEvidence = 20
)

// CheckResult is the outcome of one check on an endpoint.
type CheckResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	// Evidence is what is wrong, one item per problem. The same problem must
	// always give the same text, because accepted findings are compared by it:
	// no counters, process ids or ages.
	Evidence []string `json:"evidence,omitempty"`
	More     int      `json:"more,omitempty"` // items over MaxCheckEvidence
	Detail   string   `json:"detail,omitempty"`
}

// HardeningReport is the outcome of every check that exists for the
// endpoint's operating system.
type HardeningReport struct {
	CheckedAt int64         `json:"checked_at"`
	Results   []CheckResult `json:"results"`
}

// CheckDef describes a configuration check.
type CheckDef struct {
	ID       string `json:"id"`
	OS       string `json:"os,omitempty"` // empty: every operating system
	Area     string `json:"area"`
	Severity string `json:"severity"` // critical | high | medium | low
	Name     string `json:"name"`     // what is checked
	Problem  string `json:"problem"`  // what it means when it fails
	Why      string `json:"why"`
	Fix      string `json:"fix"`
}

// Checks is the catalogue shared by server (for the texts) and agent (for
// execution). An agent reports exactly the checks for its operating system.
var Checks = []CheckDef{
	// Every operating system.
	{ID: "exposed-services", Area: "Network", Severity: "high", Name: "Unprotected services on the network",
		Problem: "Services that often run without a password accept network connections",
		Why:     "Redis, Memcached, MongoDB, Elasticsearch, etcd, the Docker API, the kubelet's read-only port and X11 are commonly run without authentication. Anyone who can reach such a port may be able to read the data or take over the machine. This check sees which addresses the services listen on. It can't see whether a password is set, or whether a firewall blocks the port.",
		Fix:     "Bind the service to 127.0.0.1 or a private interface, or require authentication and restrict the port in the firewall. Ports published by Docker bypass ufw and firewalld rules: publish them as 127.0.0.1:PORT:PORT."},
	{ID: "cleartext-services", Area: "Network", Severity: "medium", Name: "Unencrypted remote access",
		Problem: "Telnet, FTP or similar services accept network connections",
		Why:     "Telnet, rlogin, rexec and TFTP send everything unencrypted, and FTP does unless TLS is set up. Passwords can be read by anyone on the path.",
		Fix:     "Turn the service off and use SSH or SFTP instead."},
	{ID: "agent-transport", Area: "Ranium", Severity: "high", Name: "Agent connection",
		Problem: "The Ranium agent's connection to the server can be tampered with",
		Why:     "The agent runs with full privileges and installs updates, including new versions of itself, when the server says so. Without verified HTTPS, someone on the network path can pose as the server.",
		Fix:     "Serve Ranium over HTTPS with a certificate the endpoints trust (--tls-cert and --tls-key, or a TLS proxy), then run the install command from Settings again on this endpoint, without --insecure."},
	{ID: "secure-boot", Area: "System", Severity: "low", Name: "Secure Boot",
		Problem: "Secure Boot is turned off",
		Why:     "Without Secure Boot, malware with administrator rights can replace the boot loader and survive a reinstall of the operating system.",
		Fix:     "Turn on Secure Boot in the UEFI firmware settings, or in the settings of the virtual machine. Drivers and kernel modules that aren't signed stop loading, so check for those first."},

	// Linux.
	{ID: "ssh-root-password", OS: "linux", Area: "SSH", Severity: "high", Name: "SSH root login",
		Problem: "Root can log in over SSH with a password",
		Why:     "Every Linux machine has a root account, so attackers only need to guess the password, and success gives full control at once.",
		Fix:     "Set \"PermitRootLogin prohibit-password\" (keys only) or \"PermitRootLogin no\" in the SSH server configuration, and reload it. Make sure another way in works first."},
	{ID: "ssh-password-login", OS: "linux", Area: "SSH", Severity: "medium", Name: "SSH password login",
		Problem: "SSH accepts passwords",
		Why:     "Passwords can be guessed or reused from other leaks. SSH servers on the internet are attacked this way all the time. Keys can't be guessed.",
		Fix:     "Install SSH keys for everyone who needs access, then set \"PasswordAuthentication no\" and \"KbdInteractiveAuthentication no\" in the SSH server configuration, and reload it. A finding with \"Match\" comes from a block that only applies to some connections: change it there."},
	{ID: "ssh-empty-passwords", OS: "linux", Area: "SSH", Severity: "critical", Name: "SSH empty passwords",
		Problem: "SSH lets accounts without a password log in",
		Why:     "Anyone who can reach the SSH port can log in to an account that has no password.",
		Fix:     "Set \"PermitEmptyPasswords no\" in the SSH server configuration, and reload it."},
	{ID: "ssh-weak-crypto", OS: "linux", Area: "SSH", Severity: "low", Name: "SSH algorithms",
		Problem: "SSH allows outdated algorithms",
		Why:     "CBC and RC4 ciphers, MD5 message authentication and SHA-1 key exchange have known weaknesses. Current SSH clients don't need them.",
		Fix:     "Remove the listed algorithms from Ciphers, MACs and KexAlgorithms in the SSH server configuration. On RHEL, Rocky, Alma and Fedora they come from the system-wide policy: see update-crypto-policies."},
	{ID: "empty-passwords", OS: "linux", Area: "Accounts", Severity: "critical", Name: "Accounts without a password",
		Problem: "Accounts can log in without a password",
		Why:     "Anyone with access to a console, or to a service that allows empty passwords, can use these accounts.",
		Fix:     "Set a password with \"passwd NAME\", or lock the account with \"passwd -l NAME\"."},
	{ID: "extra-root-accounts", OS: "linux", Area: "Accounts", Severity: "high", Name: "Additional root accounts",
		Problem: "Accounts other than root have full root rights",
		Why:     "An account with user ID 0 is root under another name. It is easily overlooked, and a common way for attackers to keep access.",
		Fix:     "Find out who created the account. Remove it, or give it its own user ID and use sudo instead."},
	{ID: "weak-password-hashes", OS: "linux", Area: "Accounts", Severity: "medium", Name: "Password storage",
		Problem: "Passwords are stored with an outdated hash",
		Why:     "DES and MD5 password hashes can be cracked quickly if the shadow file or a backup of it leaks.",
		Fix:     "Set ENCRYPT_METHOD to YESCRYPT or SHA512 in /etc/login.defs, check the pam_unix options, and have these accounts set their password again."},
	{ID: "passwordless-sudo", OS: "linux", Area: "Accounts", Severity: "medium", Name: "Root rights without a password",
		Problem: "Accounts can become root without entering a password",
		Why:     "Anyone who gets into such an account, for example through a stolen key or a compromised program, has full control of the machine. Cloud images set this up for their default user.",
		Fix:     "Remove NOPASSWD (sudo) or nopass (doas) from the rule, or limit it to the commands that need it. The account needs a password first."},
	{ID: "sensitive-file-access", OS: "linux", Area: "Files", Severity: "high", Name: "Password and key files",
		Problem: "Password or key files are open to other users",
		Why:     "Readable password hashes can be cracked, and readable SSH host keys let someone pose as this server. If the files can be changed, any user can become root.",
		Fix:     "Restore the owner and permissions, for example \"chown root FILE\" and \"chmod 600 FILE\" for host keys, or 640 with the group shadow for /etc/shadow on Debian and Ubuntu. Passwords and keys that were readable should be replaced."},
	{ID: "root-run-files", OS: "linux", Area: "Files", Severity: "high", Name: "Files run by root",
		Problem: "Other users can change files that root runs",
		Why:     "Whoever can change a service, cron job, login script or program used by root can run anything as root.",
		Fix:     "Give the files back to root and remove write access for others: \"chown root FILE\" and \"chmod go-w FILE\"."},
	{ID: "setuid-shells", OS: "linux", Area: "Files", Severity: "critical", Name: "Setuid programs",
		Problem: "Programs that can start a shell run as root for every user",
		Why:     "Shells, interpreters, editors and similar tools give any local user full control when they are setuid root. No distribution ships them this way, so it may be the trace of a break-in.",
		Fix:     "Find out how it happened, then remove the bit with \"chmod u-s FILE\"."},
	{ID: "shared-directories", OS: "linux", Area: "Files", Severity: "medium", Name: "Shared temporary directories",
		Problem: "Users can delete or replace each other's temporary files",
		Why:     "Without the sticky bit on a directory everyone can write to, any user can swap files that other users' programs, including root's, are about to use.",
		Fix:     "Run \"chmod 1777 DIRECTORY\"."},
	{ID: "docker-socket", OS: "linux", Area: "Files", Severity: "critical", Name: "Docker socket",
		Problem: "Every local user can control Docker",
		Why:     "Whoever can use the Docker socket can start a container with access to the whole machine, and so become root.",
		Fix:     "Run \"chmod 660 /var/run/docker.sock\" and find out what changed it. Check SocketMode in docker.socket."},
	{ID: "firewall", OS: "linux", Area: "Network", Severity: "medium", Name: "Firewall",
		Problem: "No firewall blocks unexpected incoming connections",
		Why:     "Every service that listens on the network can be reached, including ones started by accident. A firewall outside the machine, such as a cloud provider's security group, isn't visible here.",
		Fix:     "Turn on ufw, firewalld or an nftables ruleset that drops incoming connections by default. Allow SSH and the services you need first."},
	{ID: "kernel-protections", OS: "linux", Area: "System", Severity: "medium", Name: "Kernel protections",
		Problem: "Protections built into the kernel are turned off",
		Why:     "These settings make vulnerabilities harder to exploit. Distributions turn them on, so something on this machine turned them off.",
		Fix:     "Look for the settings in /etc/sysctl.conf and /etc/sysctl.d, remove or correct them, and run \"sysctl --system\"."},
	{ID: "mandatory-access-control", OS: "linux", Area: "System", Severity: "medium", Name: "SELinux or AppArmor",
		Problem: "SELinux or AppArmor isn't enforcing its rules",
		Why:     "They limit what a service can do after it has been compromised. The distribution turns one of them on by default.",
		Fix:     "SELinux: set SELINUX=enforcing in /etc/selinux/config and restart. If it was fully disabled, run it as permissive first, so that files get their labels. AppArmor: remove apparmor=0 from the kernel command line and enable the apparmor service."},
	{ID: "unsigned-packages", OS: "linux", Area: "System", Severity: "high", Name: "Package signatures",
		Problem: "Packages can be installed without checking their signature",
		Why:     "Signatures prove that packages come from the repository's owner. Without the check, someone on the network path or with access to a mirror can install software as root.",
		Fix:     "apt: remove trusted=yes and the AllowUnauthenticated or AllowInsecureRepositories options, and add the repository's key with signed-by. dnf: set gpgcheck=1 and gpgkey for the repository."},

	// Windows.
	{ID: "win-firewall", OS: "windows", Area: "Network", Severity: "high", Name: "Windows Firewall",
		Problem: "Windows Firewall is turned off",
		Why:     "Every service that listens on the network can be reached, including file sharing and remote management.",
		Fix:     "Run \"Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True\" as administrator, or turn it on in Group Policy."},
	{ID: "win-antivirus", OS: "windows", Area: "System", Severity: "high", Name: "Virus protection",
		Problem: "Real-time virus protection isn't running",
		Why:     "Malware isn't stopped when it is downloaded or started.",
		Fix:     "Turn on real-time protection in Windows Security, or check why the installed antivirus program isn't active."},
	{ID: "win-smb1", OS: "windows", Area: "Network", Severity: "high", Name: "SMB version 1",
		Problem: "File sharing accepts the outdated SMB 1 protocol",
		Why:     "SMB 1 has no protection against tampering, and worms such as WannaCry spread through it.",
		Fix:     "Run \"Set-SmbServerConfiguration -EnableSMB1Protocol $false\" as administrator. Very old devices, such as some scanners, may lose access."},
	{ID: "win-smb-signing", OS: "windows", Area: "Network", Severity: "low", Name: "SMB signing",
		Problem: "File sharing doesn't require signed connections",
		Why:     "Without signing, an attacker on the local network can relay a user's login to this machine. Requiring it is only the default in recent versions of Windows.",
		Fix:     "Run \"Set-SmbServerConfiguration -RequireSecuritySignature $true\" as administrator."},
	{ID: "win-rdp-nla", OS: "windows", Area: "Network", Severity: "high", Name: "Remote Desktop authentication",
		Problem: "Remote Desktop doesn't require Network Level Authentication",
		Why:     "The logon screen and the code behind it can be reached without logging in. Vulnerabilities such as BlueKeep were exploited this way.",
		Fix:     "Turn on \"Require devices to use Network Level Authentication\" in the Remote Desktop settings, or in Group Policy."},
	{ID: "win-uac", OS: "windows", Area: "Accounts", Severity: "high", Name: "User Account Control",
		Problem: "Programs can get administrator rights without asking",
		Why:     "Any program an administrator starts, including malware, can change the whole system without a prompt.",
		Fix:     "Set the User Account Control slider to its default, or set EnableLUA to 1 and ConsentPromptBehaviorAdmin to 5 in the registry, and restart."},
	{ID: "win-guest", OS: "windows", Area: "Accounts", Severity: "medium", Name: "Guest account",
		Problem: "The guest account is turned on",
		Why:     "Anyone can use the machine or its shares without having an account.",
		Fix:     "Run \"Disable-LocalUser\" with the name of the account as administrator."},
	{ID: "win-autologon", OS: "windows", Area: "Accounts", Severity: "high", Name: "Automatic logon",
		Problem: "A password for automatic logon is stored in plain text",
		Why:     "Every user of the machine can read the password from the registry, and while automatic logon is on, anyone who turns the machine on is logged on. Turning it off can leave the password behind.",
		Fix:     "Delete DefaultPassword and set AutoAdminLogon to 0 under HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon, and change the password. If automatic logon is needed, the Autologon tool from Sysinternals stores the password encrypted."},
	{ID: "win-weak-credentials", OS: "windows", Area: "Accounts", Severity: "high", Name: "Outdated password handling",
		Problem: "Windows stores or sends passwords in a form that is easy to steal",
		Why:     "Plain-text passwords in memory, LM hashes and the first version of NTLM let an attacker who gets into one machine move on to others.",
		Fix:     "In the registry, set UseLogonCredential to 0 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest, and LmCompatibilityLevel to 5 and NoLMHash to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa. Old devices that only support NTLMv1 lose access."},
	{ID: "win-lsa-protection", OS: "windows", Area: "Accounts", Severity: "low", Name: "LSA protection",
		Problem: "The process that holds credentials isn't protected",
		Why:     "Tools such as Mimikatz can read password hashes from its memory once they have administrator rights.",
		Fix:     "Set RunAsPPL to 2 (a DWORD) under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa and restart. Check first that smart card and password filter software is compatible."},
	{ID: "win-installer-elevated", OS: "windows", Area: "Accounts", Severity: "high", Name: "Installer rights",
		Problem: "The policy to install every program with full system rights is on",
		Why:     "If the policy is on for a user as well as for the computer, that user can run anything as SYSTEM by packing it into an installer.",
		Fix:     "Set \"Always install with elevated privileges\" to Not configured or Disabled in Group Policy, for both the computer and users."},
	{ID: "win-bitlocker", OS: "windows", Area: "System", Severity: "medium", Name: "Drive encryption",
		Problem: "The Windows drive isn't encrypted",
		Why:     "Whoever steals or finds the machine, or its drive, can read everything on it.",
		Fix:     "Turn on BitLocker or device encryption, and keep the recovery key somewhere else."},
}

// CheckByID returns the definition of a check.
func CheckByID(id string) (CheckDef, bool) {
	for _, c := range Checks {
		if c.ID == id {
			return c, true
		}
	}
	return CheckDef{}, false
}
