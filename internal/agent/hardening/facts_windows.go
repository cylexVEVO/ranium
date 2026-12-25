package hardening

import (
	"context"

	"ranium/internal/agent/pkgmgr"
)

// The script only collects values: what they mean is decided in winfacts.go.
// Val returns $null for a value that doesn't exist, and Gather records why a
// group of values couldn't be read.
const factsScript = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$f = @{ errors = @{} }
function Val($path, $name) {
  $k = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
  if ($k) { return $k.GetValue($name, $null) }
  return $null
}
function Num($path, $name) {
  $v = Val $path $name
  if ($null -eq $v) { return $null }
  return [int]$v
}
function Gather($name, $block) {
  try { . $block } catch { $f.errors[$name] = [string]$_.Exception.Message }
}
Gather 'os' { $f.product_type = [int](Get-CimInstance Win32_OperatingSystem).ProductType }
Gather 'firewall' {
  $p = @{}
  Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { $p[[string]$_.Name] = ([string]$_.Enabled -eq 'True') }
  $f.firewall = $p
}
Gather 'defender' {
  $s = Get-MpComputerStatus
  $f.defender_real_time = [bool]($s.AntivirusEnabled -and $s.RealTimeProtectionEnabled)
  $f.defender_mode = [string]$s.AMRunningMode
}
Gather 'antivirus' {
  $f.other_antivirus = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
    ForEach-Object { @{ name = [string]$_.displayName; state = [int]$_.productState } })
}
Gather 'smb' {
  $s = Get-SmbServerConfiguration
  $f.smb1 = [bool]$s.EnableSMB1Protocol
  $f.smb_signing = [bool]$s.RequireSecuritySignature
}
Gather 'registry' {
  $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $tsPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  $f.rdp_denied = Num $tsPolicy 'fDenyTSConnections'
  if ($null -eq $f.rdp_denied) { $f.rdp_denied = Num $ts 'fDenyTSConnections' }
  $f.rdp_nla = Num $tsPolicy 'UserAuthentication'
  if ($null -eq $f.rdp_nla) { $f.rdp_nla = Num "$ts\WinStations\RDP-Tcp" 'UserAuthentication' }
  $uac = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  $f.enable_lua = Num $uac 'EnableLUA'
  $f.admin_consent = Num $uac 'ConsentPromptBehaviorAdmin'
  $logon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  $auto = Val $logon 'AutoAdminLogon'
  if ($null -ne $auto) { $f.auto_logon = [string]$auto }
  $f.auto_logon_password = -not [string]::IsNullOrEmpty([string](Val $logon 'DefaultPassword'))
  $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  $f.wdigest = Num 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
  $f.lm_level = Num $lsa 'LmCompatibilityLevel'
  $f.no_lm_hash = Num $lsa 'NoLMHash'
  $f.run_as_ppl = Num $lsa 'RunAsPPL'
  $f.installer_elevated = Num 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
}
Gather 'guest' {
  if ($f.product_type -ne 2) {
    $g = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' } | Select-Object -First 1
    if ($g) { $f.guest_name = [string]$g.Name; $f.guest_enabled = [bool]$g.Enabled }
  }
}
Gather 'secure_boot' {
  $v = Val 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
  if ($null -ne $v) { if ([int]$v -eq 1) { $f.secure_boot = 'on' } else { $f.secure_boot = 'off' } }
  else {
    $fw = Num 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType'
    if ($fw -eq 1) { $f.secure_boot = 'unsupported' }
  }
}
Gather 'bitlocker' {
  if ($f.product_type -eq 1) {
    $v = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$($env:SystemDrive)'"
    if ($v) { $f.bitlocker = [int]$v.ProtectionStatus }
  }
}
Write-Output ('##RANIUM-JSON##' + (ConvertTo-Json -InputObject $f -Depth 5 -Compress))
`

func readFacts(ctx context.Context) (*winFacts, error) {
	var f winFacts
	if err := pkgmgr.PowerShell(ctx, nil, factsScript, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

func platformChecks(ctx context.Context) map[string]check {
	f, err := readFacts(ctx)
	if err != nil {
		f = &winFacts{} // only for the names of the checks
	}
	out := map[string]check{}
	for id, fn := range f.checks() {
		out[id] = func(context.Context) ([]string, error) {
			if err != nil {
				return nil, err
			}
			return fn()
		}
	}
	return out
}
