package pkgmgr

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf16"

	"ranium/internal/proto"
)

// Windows drives the Windows Update Agent COM API through PowerShell, so it
// works on every supported Windows release without extra modules.
type Windows struct{}

func (Windows) Name() string { return "windows" }

const jsonMarker = "##RANIUM-JSON##"

const wuSearch = `
$ErrorActionPreference = 'Stop'
$session  = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
Write-Output 'Searching for applicable updates...'
$result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
`

const wuScanScript = wuSearch + `
$out = @()
foreach ($u in $result.Updates) {
  $out += [pscustomobject]@{
    id         = $u.Identity.UpdateID
    title      = $u.Title
    kb         = (@($u.KBArticleIDs) -join ',')
    severity   = [string]$u.MsrcSeverity
    categories = @($u.Categories | ForEach-Object { $_.Name })
    size       = [int64]$u.MaxDownloadSize
  }
}
Write-Output ('` + jsonMarker + `' + (ConvertTo-Json -InputObject @($out) -Compress -Depth 4))
`

const wuInstallScript = `
$ids = ConvertFrom-Json '__IDS__'
` + wuSearch + `
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
  if ($ids -contains $u.Identity.UpdateID) {
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    [void]$coll.Add($u)
    Write-Output ("Selected: " + $u.Title)
  }
}
if ($coll.Count -eq 0) {
  Write-Output 'Nothing to install.'
  Write-Output '` + jsonMarker + `{"result":2,"reboot_required":false}'
  exit 0
}
Write-Output ("Downloading {0} update(s)..." -f $coll.Count)
$dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll
$dr = $dl.Download()
Write-Output ("Download result code: {0}" -f [int]$dr.ResultCode)
Write-Output 'Installing...'
$inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
$ir = $inst.Install()
$names = @{0='NotStarted';1='InProgress';2='Succeeded';3='SucceededWithErrors';4='Failed';5='Aborted'}
for ($n = 0; $n -lt $coll.Count; $n++) {
  $code = [int]$ir.GetUpdateResult($n).ResultCode
  Write-Output ("{0}: {1}" -f $coll.Item($n).Title, $names[$code])
}
Write-Output ('` + jsonMarker + `' + (ConvertTo-Json -InputObject @{ result = [int]$ir.ResultCode; reboot_required = [bool]$ir.RebootRequired } -Compress))
`

const rebootCheckScript = `
$r = $false
try { $r = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $r = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $r = $true }
Write-Output ('` + jsonMarker + `' + (ConvertTo-Json -InputObject ([bool]$r) -Compress))
`

const installedScript = `
$paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
         'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$rows = Get-ItemProperty $paths -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName } |
  ForEach-Object { [pscustomobject]@{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion } }
Write-Output ('` + jsonMarker + `' + (ConvertTo-Json -InputObject @($rows) -Compress))
`

// PowerShell runs a script via -EncodedCommand (UTF-16LE base64), which
// sidesteps all quoting issues. Lines before the JSON marker go to log.
func PowerShell(ctx context.Context, log io.Writer, script string, v any) error {
	// Surface terminating errors as log output instead of losing them on stderr.
	script = "try {\n" + script + "\n} catch { Write-Output ('ERROR: ' + $_.Exception.Message); exit 1 }"
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	enc := base64.StdEncoding.EncodeToString(b)
	out, code, err := output(ctx, nil, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc)
	if err != nil {
		return err
	}
	var payload string
	for _, l := range lines(out) {
		if strings.HasPrefix(l, jsonMarker) {
			payload = strings.TrimPrefix(l, jsonMarker)
		} else if log != nil {
			fmt.Fprintln(log, l)
		}
	}
	if payload == "" {
		return fmt.Errorf("powershell exited with code %d and produced no result", code)
	}
	if v != nil {
		return json.Unmarshal([]byte(payload), v)
	}
	return nil
}

type wuUpdate struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	KB         string   `json:"kb"`
	Severity   string   `json:"severity"`
	Categories []string `json:"categories"`
	Size       int64    `json:"size"`
}

func (w Windows) Scan(ctx context.Context, log io.Writer) ([]proto.Update, error) {
	var raw []wuUpdate
	if err := PowerShell(ctx, log, wuScanScript, &raw); err != nil {
		return nil, err
	}
	return convertWU(raw), nil
}

func convertWU(raw []wuUpdate) []proto.Update {
	ups := make([]proto.Update, 0, len(raw))
	for _, r := range raw {
		sev := strings.ToLower(r.Severity)
		if sev == "" {
			sev = "unspecified"
		}
		sec := r.Severity != ""
		for _, c := range r.Categories {
			if c == "Security Updates" || c == "Critical Updates" {
				sec = true
			}
		}
		name := r.Title
		if r.KB != "" {
			name = "KB" + strings.ReplaceAll(r.KB, ",", ", KB")
		}
		ups = append(ups, proto.Update{
			ID: r.ID, Name: name, Title: r.Title, KB: r.KB, Severity: sev, Security: sec,
			SizeBytes: r.Size, Repo: strings.Join(r.Categories, ", "),
		})
	}
	return ups
}

var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (w Windows) Install(ctx context.Context, mode string, ids []string, log io.Writer) error {
	if mode == proto.PatchAll || mode == proto.PatchSecurity {
		ups, err := w.Scan(ctx, log)
		if err != nil {
			return err
		}
		ids = ids[:0]
		for _, u := range ups {
			if mode == proto.PatchAll || u.Security {
				ids = append(ids, u.ID)
			}
		}
		if len(ids) == 0 {
			fmt.Fprintln(log, "No applicable updates.")
			return nil
		}
	} else if mode != proto.PatchSelected {
		return fmt.Errorf("unknown patch mode %q", mode)
	}
	for _, id := range ids {
		if !guidRe.MatchString(id) {
			return fmt.Errorf("invalid update id %q", id)
		}
	}
	idJSON, _ := json.Marshal(ids) // GUIDs only, so safe inside a single-quoted string
	var res struct {
		Result         int  `json:"result"`
		RebootRequired bool `json:"reboot_required"`
	}
	if err := PowerShell(ctx, log, strings.Replace(wuInstallScript, "__IDS__", string(idJSON), 1), &res); err != nil {
		return err
	}
	if res.RebootRequired {
		fmt.Fprintln(log, "A reboot is required to complete installation.")
	}
	if res.Result >= 4 {
		return fmt.Errorf("windows update installation failed (result code %d)", res.Result)
	}
	return nil
}

func (Windows) RebootRequired(ctx context.Context) bool {
	var r bool
	_ = PowerShell(ctx, nil, rebootCheckScript, &r)
	return r
}

func (Windows) Installed(ctx context.Context, name string, exact bool) ([]string, error) {
	var raw []struct{ Name, Version string }
	if err := PowerShell(ctx, nil, installedScript, &raw); err != nil {
		return nil, err
	}
	needle := strings.ToLower(name)
	var rows []string
	for _, r := range raw {
		n := strings.ToLower(r.Name)
		if name == "" || (exact && n == needle) || (!exact && strings.Contains(n, needle)) {
			rows = append(rows, strings.TrimSpace(r.Name+" "+r.Version))
		}
	}
	return rows, nil
}
