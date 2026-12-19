package server

import (
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
)

var agentFileRe = regexp.MustCompile(`^ranium-agent-(linux|windows)-(amd64|arm64)(\.exe)?$`)

const installShTmpl = `#!/bin/sh
# Ranium agent installer for Linux (apt, dnf and apk based systems).
# Usage: curl -fsSL __SERVER__/install.sh | sudo sh -s -- <enroll-token>
set -eu
SERVER="__SERVER__"
TOKEN="${1:-${RANIUM_ENROLL_TOKEN:-}}"
if [ -z "$TOKEN" ]; then echo "usage: install.sh <enroll-token>" >&2; exit 1; fi
if [ "$(id -u)" != "0" ]; then echo "ranium: the installer must run as root" >&2; exit 1; fi
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "ranium: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
URL="$SERVER/download/ranium-agent-linux-$ARCH"
DEST=/usr/local/bin/ranium-agent
mkdir -p /usr/local/bin
echo "Downloading $URL"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL -o "$DEST.new" "$URL"
else
  wget -q -O "$DEST.new" "$URL"
fi
chmod 0755 "$DEST.new"
mv -f "$DEST.new" "$DEST"
"$DEST" install --server "$SERVER" --enroll-token "$TOKEN"
`

const installPs1Tmpl = `# Ranium agent installer for Windows. Run from an elevated PowerShell:
#   & ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing '__SERVER__/install.ps1').Content)) -Token '<enroll-token>'
param([Parameter(Mandatory = $true)][string]$Token)
$ErrorActionPreference = 'Stop'
$server = '__SERVER__'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this installer from an elevated (Administrator) PowerShell.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$dir = Join-Path $env:ProgramFiles 'Ranium'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$exe = Join-Path $dir 'ranium-agent.exe'
Stop-Service -Name 'ranium-agent' -ErrorAction SilentlyContinue
Write-Host "Downloading $server/download/ranium-agent-windows-$arch.exe"
Invoke-WebRequest -UseBasicParsing "$server/download/ranium-agent-windows-$arch.exe" -OutFile $exe
& $exe install --server $server --enroll-token $Token
if ($LASTEXITCODE -ne 0) { throw "ranium-agent install failed with exit code $LASTEXITCODE" }
`

func (s *Server) installSh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = w.Write([]byte(strings.ReplaceAll(installShTmpl, "__SERVER__", shellSafe(s.publicURL(r)))))
}

func (s *Server) installPs1(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(strings.ReplaceAll(installPs1Tmpl, "__SERVER__", shellSafe(s.publicURL(r)))))
}

// shellSafe strips characters that could break out of the quoted strings in
// the installer templates (the URL can come from the request's Host header).
func shellSafe(u string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(":/.-_[]%", r):
			return r
		}
		return -1
	}, u)
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if !agentFileRe.MatchString(name) {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeFile(w, r, filepath.Join(s.opt.AgentsDir, name))
}
