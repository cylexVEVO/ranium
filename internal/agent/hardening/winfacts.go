package hardening

import (
	"errors"
	"fmt"
	"strings"
)

// winFacts is what the PowerShell script reports. A nil field is a value that
// doesn't exist, and Errors says which groups couldn't be read. The rules are
// kept apart from the script so that they can be tested on any system.
type winFacts struct {
	ProductType int               `json:"product_type"` // 1 workstation, 2 domain controller, 3 server
	Errors      map[string]string `json:"errors"`

	Firewall map[string]bool `json:"firewall"` // by profile

	DefenderRealTime *bool   `json:"defender_real_time"`
	DefenderMode     *string `json:"defender_mode"`
	OtherAntivirus   []struct {
		Name  string `json:"name"`
		State int    `json:"state"`
	} `json:"other_antivirus"`

	SMB1       *bool `json:"smb1"`
	SMBSigning *bool `json:"smb_signing"`

	RDPDenied *int `json:"rdp_denied"`
	RDPNLA    *int `json:"rdp_nla"`

	EnableLUA    *int `json:"enable_lua"`
	AdminConsent *int `json:"admin_consent"`

	GuestName    *string `json:"guest_name"`
	GuestEnabled *bool   `json:"guest_enabled"`

	AutoLogon         *string `json:"auto_logon"`
	AutoLogonPassword bool    `json:"auto_logon_password"` // whether there is one, never the password

	WDigest   *int `json:"wdigest"`
	LMLevel   *int `json:"lm_level"`
	NoLMHash  *int `json:"no_lm_hash"`
	RunAsPPL  *int `json:"run_as_ppl"`
	Installer *int `json:"installer_elevated"`

	SecureBoot *string `json:"secure_boot"` // on | off | unsupported
	BitLocker  *int    `json:"bitlocker"`   // ProtectionStatus: 0 off, 1 on, 2 unknown
}

func is(v *int, want int) bool { return v != nil && *v == want }

// group returns an error if a group of facts couldn't be read.
func (f *winFacts) group(name string) error {
	if e := f.Errors[name]; e != "" {
		return errors.New(e)
	}
	return nil
}

func (f *winFacts) checks() map[string]func() ([]string, error) {
	return map[string]func() ([]string, error){
		"win-firewall":           f.firewall,
		"win-antivirus":          f.antivirus,
		"win-smb1":               f.smb1,
		"win-smb-signing":        f.smbSigning,
		"win-rdp-nla":            f.rdp,
		"win-uac":                f.uac,
		"win-guest":              f.guest,
		"win-autologon":          f.autoLogon,
		"win-weak-credentials":   f.weakCredentials,
		"win-lsa-protection":     f.lsaProtection,
		"win-installer-elevated": f.installer,
		"win-bitlocker":          f.bitlocker,
		"secure-boot":            f.secureBoot,
	}
}

func (f *winFacts) firewall() (out []string, err error) {
	if err := f.group("firewall"); err != nil {
		return nil, err
	}
	if len(f.Firewall) == 0 {
		return nil, errors.New("no firewall profiles found")
	}
	for name, on := range f.Firewall {
		if !on {
			out = append(out, "Off for the "+strings.ToLower(name)+" profile")
		}
	}
	return out, nil
}

func (f *winFacts) antivirus() ([]string, error) {
	if f.DefenderRealTime != nil && *f.DefenderRealTime {
		return nil, nil
	}
	var off []string
	for _, av := range f.OtherAntivirus {
		if strings.Contains(av.Name, "Defender") {
			continue // reported above, more reliably
		}
		if av.State&0xf000 == 0x1000 {
			return nil, nil
		}
		off = append(off, av.Name+" is turned off")
	}
	if len(off) > 0 {
		return off, nil
	}
	// Defender steps back when another product has taken over. Windows Server
	// doesn't say which one that is.
	if f.DefenderMode != nil && (strings.Contains(*f.DefenderMode, "Passive") || strings.Contains(*f.DefenderMode, "EDR")) {
		return nil, nil
	}
	if f.DefenderRealTime != nil {
		return []string{"Real-time protection of Microsoft Defender is off"}, nil
	}
	return nil, errors.New("Microsoft Defender doesn't answer, and no other antivirus program is registered")
}

func (f *winFacts) smb1() ([]string, error) {
	if err := f.group("smb"); err != nil {
		return nil, err
	}
	if f.SMB1 == nil {
		return nil, errors.New("the file sharing settings can't be read")
	}
	if *f.SMB1 {
		return []string{"The SMB server accepts SMB 1"}, nil
	}
	return nil, nil
}

func (f *winFacts) smbSigning() ([]string, error) {
	if err := f.group("smb"); err != nil {
		return nil, err
	}
	if f.SMBSigning == nil {
		return nil, errors.New("the file sharing settings can't be read")
	}
	if !*f.SMBSigning {
		return []string{"Signing is optional for the SMB server"}, nil
	}
	return nil, nil
}

func (f *winFacts) rdp() ([]string, error) {
	if err := f.group("registry"); err != nil {
		return nil, err
	}
	if !is(f.RDPDenied, 0) {
		return nil, notApplicable("Remote Desktop is turned off")
	}
	if is(f.RDPNLA, 0) {
		return []string{"Remote Desktop is on without Network Level Authentication"}, nil
	}
	return nil, nil
}

func (f *winFacts) uac() ([]string, error) {
	if err := f.group("registry"); err != nil {
		return nil, err
	}
	if is(f.EnableLUA, 0) {
		return []string{"User Account Control is turned off"}, nil
	}
	if is(f.AdminConsent, 0) {
		return []string{"Administrators aren't asked before a program gets full rights"}, nil
	}
	return nil, nil
}

func (f *winFacts) guest() ([]string, error) {
	if f.ProductType == 2 {
		return nil, notApplicable("A domain controller has no local accounts")
	}
	if err := f.group("guest"); err != nil {
		return nil, err
	}
	if f.GuestEnabled != nil && *f.GuestEnabled {
		name := "Guest"
		if f.GuestName != nil {
			name = *f.GuestName
		}
		return []string{name}, nil
	}
	return nil, nil
}

func (f *winFacts) autoLogon() ([]string, error) {
	if err := f.group("registry"); err != nil {
		return nil, err
	}
	if !f.AutoLogonPassword {
		return nil, nil
	}
	if f.AutoLogon != nil && *f.AutoLogon == "1" {
		return []string{"The password is in the registry"}, nil
	}
	return []string{"The password is still in the registry, although automatic logon is off"}, nil
}

func (f *winFacts) weakCredentials() (out []string, err error) {
	if err := f.group("registry"); err != nil {
		return nil, err
	}
	if is(f.WDigest, 1) {
		out = append(out, "Passwords are kept in memory as plain text (WDigest)")
	}
	if f.LMLevel != nil && *f.LMLevel < 3 { // not set means 3
		out = append(out, fmt.Sprintf("LM and NTLMv1 are used for logins to other machines (LmCompatibilityLevel is %d)", *f.LMLevel))
	}
	if is(f.NoLMHash, 0) {
		out = append(out, "LM hashes of new passwords are stored (NoLMHash is 0)")
	}
	return out, nil
}

func (f *winFacts) lsaProtection() ([]string, error) {
	if err := f.group("registry"); err != nil {
		return nil, err
	}
	if f.RunAsPPL == nil || *f.RunAsPPL == 0 {
		return []string{"RunAsPPL isn't set"}, nil
	}
	return nil, nil
}

func (f *winFacts) installer() ([]string, error) {
	if err := f.group("registry"); err != nil {
		return nil, err
	}
	if is(f.Installer, 1) {
		return []string{"AlwaysInstallElevated is 1 for the computer"}, nil
	}
	return nil, nil
}

func (f *winFacts) bitlocker() ([]string, error) {
	if err := f.group("os"); err != nil {
		return nil, err
	}
	if f.ProductType != 1 {
		return nil, notApplicable("Only checked on workstations")
	}
	if err := f.group("bitlocker"); err != nil {
		return nil, err
	}
	switch {
	case is(f.BitLocker, 0):
		return []string{"BitLocker protection is off for the Windows drive"}, nil
	case is(f.BitLocker, 1):
		return nil, nil
	}
	return nil, errors.New("Windows doesn't say whether the drive is encrypted")
}

func (f *winFacts) secureBoot() ([]string, error) {
	if err := f.group("secure_boot"); err != nil {
		return nil, err
	}
	if f.SecureBoot == nil {
		return nil, errors.New("Windows doesn't say whether Secure Boot is on")
	}
	switch *f.SecureBoot {
	case "on":
		return nil, nil
	case "off":
		return []string{"Secure Boot is off"}, nil
	}
	return nil, notApplicable("The machine doesn't start through UEFI")
}
