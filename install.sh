#!/bin/sh
# Ranium server installer for Linux (systemd or OpenRC).
#
# Installs the latest GitHub release of ranium-server plus the agent binaries it
# hands out to endpoints, creates a "ranium" system user and a service, and
# starts it. Re-running it upgrades in place; configuration and data are kept.
#
#   curl -fsSL https://raw.githubusercontent.com/cylexVEVO/ranium/main/install.sh | sudo sh
#   curl -fsSL .../install.sh | sudo sh -s -- --version v0.1.0 --listen :8443 --public-url https://ranium.example.com
#   curl -fsSL .../install.sh | sudo sh -s -- --uninstall [--purge]
#
# Agents are not installed with this script: once the server is running, copy
# the per-platform install command from the console's Settings page.
set -eu

REPO="${RANIUM_REPO:-cylexVEVO/ranium}"
VERSION="${RANIUM_VERSION:-latest}"
BASE_URL="${RANIUM_BASE_URL:-}" # override the download location (mirrors, testing)
MIRROR="$BASE_URL"
LISTEN=""
PUBLIC_URL=""
ACTION=install
PURGE=0
NO_SERVICE=0

BIN=/usr/local/bin/ranium-server
SHARE=/usr/local/share/ranium
AGENTS="$SHARE/agents"
CONF_DIR=/etc/ranium
ENV_FILE="$CONF_DIR/server.env"
DATA=/var/lib/ranium
LOG_DIR=/var/log/ranium
SVC=ranium-server
UPDATER="$SHARE/update"
UPDATE_DIR=/var/lib/ranium-update # written by the update helper only
UPDATE_SVC=ranium-update
USER_NAME=ranium

usage() {
	cat <<EOF
Usage: install.sh [options]

  --version TAG       release to install (default: latest)
  --listen ADDR       listen address written to $ENV_FILE on first install (default :8080)
  --public-url URL    URL agents use to reach the server, written on first install
  --no-service        install files only; don't create or start a service
  --uninstall         remove the service and binaries (keeps data and config)
  --purge             with --uninstall, also delete $DATA, $CONF_DIR and $LOG_DIR
  -h, --help          show this help

Environment: RANIUM_VERSION, RANIUM_REPO, RANIUM_BASE_URL.
EOF
}

say() { printf 'ranium: %s\n' "$*"; }
die() { printf 'ranium: error: %s\n' "$*" >&2; exit 1; }

need_arg() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case "$1" in
	--version) need_arg "$@"; VERSION=$2; shift 2 ;;
	--listen) need_arg "$@"; LISTEN=$2; shift 2 ;;
	--public-url) need_arg "$@"; PUBLIC_URL=$2; shift 2 ;;
	--no-service) NO_SERVICE=1; shift ;;
	--uninstall) ACTION=uninstall; shift ;;
	--purge) PURGE=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option: $1" ;;
	esac
done

[ "$(uname -s)" = Linux ] || die "the server installer supports Linux only"
[ "$(id -u)" = 0 ] || die "run as root (e.g. curl ... | sudo sh)"

if [ -d /run/systemd/system ]; then
	INIT=systemd
elif command -v openrc-run >/dev/null 2>&1; then
	INIT=openrc
else
	INIT=none
fi
[ "$NO_SERVICE" = 1 ] && INIT=none

svc_stop() {
	case "$INIT" in
	systemd) systemctl stop "$SVC" 2>/dev/null || true ;;
	openrc) rc-service "$SVC" stop 2>/dev/null || true ;;
	esac
}

# --- uninstall ---------------------------------------------------------------

if [ "$ACTION" = uninstall ]; then
	svc_stop
	case "$INIT" in
	systemd)
		systemctl disable --now "$UPDATE_SVC.path" 2>/dev/null || true
		systemctl disable "$SVC" 2>/dev/null || true
		rm -f "/etc/systemd/system/$SVC.service" "/etc/systemd/system/$UPDATE_SVC.path" "/etc/systemd/system/$UPDATE_SVC.service"
		systemctl daemon-reload
		;;
	openrc)
		rc-service "$UPDATE_SVC" stop 2>/dev/null || true
		rc-update del "$UPDATE_SVC" default 2>/dev/null || true
		rc-update del "$SVC" default 2>/dev/null || true
		rm -f "/etc/init.d/$SVC" "/etc/init.d/$UPDATE_SVC"
		;;
	esac
	rm -f "$BIN"
	rm -rf "$SHARE" "$UPDATE_DIR"
	if [ "$PURGE" = 1 ]; then
		rm -rf "$DATA" "$CONF_DIR" "$LOG_DIR"
		if id "$USER_NAME" >/dev/null 2>&1; then
			userdel "$USER_NAME" 2>/dev/null || deluser "$USER_NAME" 2>/dev/null || true
		fi
		say "removed ranium-server, its data and configuration"
	else
		say "removed ranium-server (kept $DATA and $CONF_DIR; use --purge to delete them)"
	fi
	exit 0
fi

# --- download ----------------------------------------------------------------

case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "unsupported architecture: $(uname -m)" ;;
esac

if command -v curl >/dev/null 2>&1; then
	fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
	fetch() { wget -q -O "$2" "$1"; }
else
	die "curl or wget is required"
fi
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required (coreutils or busybox)"

if [ -z "$BASE_URL" ]; then
	if [ "$VERSION" = latest ]; then
		BASE_URL="https://github.com/$REPO/releases/latest/download"
	else
		BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
	fi
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
trap 'exit 1' INT TERM

say "downloading from $BASE_URL"
fetch "$BASE_URL/SHA256SUMS" "$TMP/SHA256SUMS" || die "could not download SHA256SUMS (does release '$VERSION' exist?)"

# The server for this machine, plus every agent so installers can serve them.
FILES="ranium-server-linux-$ARCH"
for f in ranium-agent-linux-amd64 ranium-agent-linux-arm64 ranium-agent-windows-amd64.exe ranium-agent-windows-arm64.exe; do
	if grep -q " $f\$" "$TMP/SHA256SUMS"; then FILES="$FILES $f"; fi
done
grep -q " ranium-server-linux-$ARCH\$" "$TMP/SHA256SUMS" || die "release has no ranium-server-linux-$ARCH"

for f in $FILES; do
	say "  $f"
	fetch "$BASE_URL/$f" "$TMP/$f" || die "download failed: $f"
	grep " $f\$" "$TMP/SHA256SUMS" >"$TMP/$f.sum"
done
(cd "$TMP" && cat ./*.sum | sha256sum -c - >/dev/null) || die "checksum verification failed"
say "checksums verified"

# --- update helper -----------------------------------------------------------

# The server runs unprivileged and can't replace itself. When someone starts an
# update in the console it creates $DATA/update-request, and this helper, run as
# root by a systemd path unit or an OpenRC service, installs the latest release.
# $DATA belongs to the service user, so the helper never reads anything there.
install_updater() {
	mkdir -p "$UPDATE_DIR"
	chmod 0755 "$UPDATE_DIR"
	# Replaced by rename: the helper may be what is running this installer.
	cat >"$UPDATER.new" <<EOF
#!/bin/sh
# Ranium server update helper, written by install.sh. Do not edit.
set -u
REPO='$REPO'
MIRROR='$MIRROR'
BIN='$BIN'
AGENTS='$AGENTS'
DATA='$DATA'
DIR='$UPDATE_DIR'
SVC='$SVC'
INIT='$INIT'
EOF
	cat >>"$UPDATER.new" <<'EOF'

REQUEST="$DATA/update-request"
READY="$DATA/server-ready"
WORK="$DIR/work"
UNIT="/etc/systemd/system/$SVC.service"
[ "$INIT" = openrc ] && UNIT="/etc/init.d/$SVC"

if [ "${1:-}" = watch ]; then
	while :; do
		if [ -e "$REQUEST" ]; then /bin/sh "$0"; fi
		sleep 2
	done
fi

started=$(date +%s)
status() { # state [message]
	printf 'state=%s\nstarted=%s\nmessage=%s\n' "$1" "$started" "${2:-}" >"$DIR/status.new"
	chmod 0644 "$DIR/status.new"
	mv -f "$DIR/status.new" "$DIR/status"
}
fail() {
	echo "$1"
	rm -rf "$WORK"
	status failed "$1"
	exit 1
}
fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 -o "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi
}
svc() {
	case "$INIT" in
	systemd) systemctl "$1" "$SVC" ;;
	openrc) rc-service "$SVC" "$1" ;;
	esac
}
wait_ready() {
	i=0
	while [ ! -e "$READY" ]; do
		[ $i -lt 60 ] || return 1
		sleep 1
		i=$((i + 1))
	done
}

status running
rm -f "$REQUEST"
: >"$DIR/log"
chmod 0644 "$DIR/log"
exec >>"$DIR/log" 2>&1

rm -rf "$WORK"
mkdir -m 0700 "$WORK" || fail "Could not create $WORK."
url="${MIRROR:-https://github.com/$REPO/releases/latest/download}"
echo "downloading the installer from $url"
{ fetch "$url/install.sh" "$WORK/install.sh" && fetch "$url/SHA256SUMS" "$WORK/SHA256SUMS"; } ||
	fail "Could not download the release."
(cd "$WORK" && grep ' install\.sh$' SHA256SUMS | sha256sum -c - >/dev/null) ||
	fail "The installer's checksum does not match."

{ mkdir "$WORK/agents" && cp -p "$BIN" "$WORK/server" && cp -p "$UNIT" "$WORK/unit"; } ||
	fail "Could not back up the current version."
for f in "$AGENTS"/ranium-agent-*; do
	[ ! -f "$f" ] || cp -p "$f" "$WORK/agents/" || fail "Could not back up the current version."
done

rm -f "$READY"
if RANIUM_REPO="$REPO" RANIUM_BASE_URL="$MIRROR" RANIUM_VERSION=latest sh "$WORK/install.sh"; then
	if wait_ready; then
		rm -rf "$WORK"
		echo "the new version is running"
		status succeeded
		exit 0
	fi
	why="The new version did not start."
else
	why="The installer failed."
	if cmp -s "$WORK/server" "$BIN" && svc status >/dev/null 2>&1; then
		fail "$why The server was not changed."
	fi
fi

echo "$why Restoring the previous version."
svc stop
{ cp -p "$WORK/server" "$BIN.new" && mv -f "$BIN.new" "$BIN" && cp -p "$WORK/unit" "$UNIT"; } || {
	status failed "$why Restoring the previous version failed too; it is kept in $WORK."
	exit 1
}
rm -f "$AGENTS"/ranium-agent-*
cp -p "$WORK"/agents/* "$AGENTS/" 2>/dev/null
if [ "$INIT" = systemd ]; then
	systemctl daemon-reload
	systemctl reset-failed "$SVC" 2>/dev/null
fi
rm -f "$READY"
svc start
wait_ready || {
	status failed "$why The previous version was restored but did not start; see the service log."
	exit 1
}
fail "$why The previous version was restored."
EOF
	chmod 0755 "$UPDATER.new"
	mv -f "$UPDATER.new" "$UPDATER"
}

# --- install -----------------------------------------------------------------

if ! id "$USER_NAME" >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		nologin=$(command -v nologin || echo /bin/false)
		useradd --system --home-dir "$DATA" --no-create-home --shell "$nologin" "$USER_NAME"
	elif command -v adduser >/dev/null 2>&1; then # busybox (Alpine)
		addgroup -S "$USER_NAME" 2>/dev/null || true
		adduser -S -D -H -h "$DATA" -s /sbin/nologin -G "$USER_NAME" "$USER_NAME"
	else
		die "cannot create user $USER_NAME: neither useradd nor adduser found"
	fi
	say "created system user $USER_NAME"
fi

UPGRADE=0
[ -x "$BIN" ] && UPGRADE=1

mkdir -p "$(dirname "$BIN")" "$AGENTS" "$CONF_DIR" "$DATA" "$LOG_DIR"
# Make sure the new binary runs on this machine before stopping the old one.
install -m 0755 "$TMP/ranium-server-linux-$ARCH" "$BIN.new"
"$BIN.new" -h >/dev/null 2>&1 || {
	rm -f "$BIN.new"
	die "the new ranium-server does not run on this machine; nothing was changed"
}
svc_stop
mv -f "$BIN.new" "$BIN"
rm -f "$AGENTS"/ranium-agent-*
for f in $FILES; do
	case "$f" in ranium-agent-*) install -m 0644 "$TMP/$f" "$AGENTS/$f" ;; esac
done
chown "$USER_NAME:$USER_NAME" "$DATA" "$LOG_DIR"
chmod 0700 "$DATA"

if [ ! -f "$ENV_FILE" ]; then
	umask 077
	cat >"$ENV_FILE" <<EOF
# ranium-server settings, read by the $SVC service. Restart it after changes.
RANIUM_LISTEN=${LISTEN:-:8080}
RANIUM_DATA=$DATA
RANIUM_AGENTS_DIR=$AGENTS
RANIUM_PUBLIC_URL=$PUBLIC_URL
# RANIUM_TLS_CERT=/etc/ranium/tls.crt
# RANIUM_TLS_KEY=/etc/ranium/tls.key
# RANIUM_SECURE_COOKIES=1
# RANIUM_TRUSTED_PROXIES=127.0.0.1,::1
# RANIUM_UPDATE_REPO=off
EOF
	[ "$REPO" = cylexVEVO/ranium ] || echo "RANIUM_UPDATE_REPO=$REPO" >>"$ENV_FILE"
	umask 022
	chown "root:$USER_NAME" "$ENV_FILE"
	chmod 0640 "$ENV_FILE"
	say "wrote $ENV_FILE"
elif [ -n "$LISTEN$PUBLIC_URL" ]; then
	say "note: $ENV_FILE exists, so --listen/--public-url were not applied; edit it instead"
fi

[ "$INIT" = none ] || install_updater

case "$INIT" in
systemd)
	mkdir -p /etc/systemd/system
	cat >"/etc/systemd/system/$SVC.service" <<EOF
[Unit]
Description=Ranium endpoint management server
After=network-online.target
Wants=network-online.target

[Service]
User=$USER_NAME
Group=$USER_NAME
EnvironmentFile=$ENV_FILE
Environment=RANIUM_UPDATER_DIR=$UPDATE_DIR
ExecStart=$BIN
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
UMask=0077
ReadWritePaths=$DATA

[Install]
WantedBy=multi-user.target
EOF
	cat >"/etc/systemd/system/$UPDATE_SVC.service" <<EOF
[Unit]
Description=Update the Ranium server to the latest release

[Service]
Type=oneshot
ExecStart=/bin/sh $UPDATER
TimeoutStartSec=30min
EOF
	cat >"/etc/systemd/system/$UPDATE_SVC.path" <<EOF
[Unit]
Description=Watch for Ranium server updates requested in the console

[Path]
PathExists=$DATA/update-request

[Install]
WantedBy=multi-user.target
EOF
	systemctl daemon-reload
	systemctl enable --now "$UPDATE_SVC.path" >/dev/null 2>&1 || say "warning: could not start $UPDATE_SVC.path; console updates won't work"
	systemctl enable "$SVC" >/dev/null 2>&1
	systemctl restart "$SVC"
	LOGS="journalctl -u $SVC"
	;;
openrc)
	mkdir -p /etc/init.d
	cat >"/etc/init.d/$SVC" <<EOF
#!/sbin/openrc-run
description="Ranium endpoint management server"
supervisor=supervise-daemon
command="$BIN"
command_user="$USER_NAME:$USER_NAME"
output_log="$LOG_DIR/server.log"
error_log="$LOG_DIR/server.log"
respawn_delay=5
export RANIUM_UPDATER_DIR="$UPDATE_DIR"

depend() {
	need net
	after firewall
}

start_pre() {
	set -a
	. "$ENV_FILE"
	set +a
	checkpath -f -o $USER_NAME:$USER_NAME -m 0640 "$LOG_DIR/server.log"
}
EOF
	cat >"/etc/init.d/$UPDATE_SVC" <<EOF
#!/sbin/openrc-run
description="Installs Ranium server updates requested in the console"
supervisor=supervise-daemon
command="/bin/sh"
command_args="$UPDATER watch"
respawn_delay=5
EOF
	chmod 0755 "/etc/init.d/$SVC" "/etc/init.d/$UPDATE_SVC"
	rc-update add "$UPDATE_SVC" default >/dev/null 2>&1
	# Never restarted here: it may be what is running this installer.
	rc-service "$UPDATE_SVC" status >/dev/null 2>&1 || rc-service "$UPDATE_SVC" start >/dev/null || say "warning: could not start $UPDATE_SVC; console updates won't work"
	rc-update add "$SVC" default >/dev/null 2>&1
	rc-service "$SVC" restart >/dev/null
	LOGS="cat $LOG_DIR/server.log"
	;;
none)
	LOGS=""
	;;
esac

if [ "$UPGRADE" = 1 ]; then
	say "upgraded ranium-server ($VERSION)"
else
	say "installed ranium-server ($VERSION)"
fi

if [ "$INIT" = none ]; then
	say "no service was created. Start it with:"
	say "  set -a; . $ENV_FILE; set +a; su -s /bin/sh $USER_NAME -c $BIN"
	exit 0
fi

PORT=$(sed -n 's/^RANIUM_LISTEN=.*:\([0-9][0-9]*\)$/\1/p' "$ENV_FILE")
say "console: http://$(hostname 2>/dev/null || echo localhost):${PORT:-8080}"
if [ "$UPGRADE" = 0 ]; then
	# The server logs a generated admin password on its first start.
	pw=""
	i=0
	while [ $i -lt 10 ] && [ -z "$pw" ]; do
		sleep 1
		pw=$($LOGS 2>/dev/null | sed -n 's/.*Generated admin credentials: *admin \/ *//p' | tail -n 1)
		i=$((i + 1))
	done
	if [ -n "$pw" ]; then
		say "login: admin / $pw (change it under Settings)"
	else
		say "the generated admin password is in the service log: $LOGS"
	fi
fi
