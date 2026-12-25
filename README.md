<img src="assets/icon.svg" width="64" height="64" alt="">

# Ranium

Endpoint monitoring and patch management, in the spirit of Tanium: a central server with a web console, and a small agent on every machine that reports live stats, answers questions across the fleet in seconds, and installs updates on demand.

**Supported endpoints:** Windows (Windows Update), Debian/Ubuntu (apt), Fedora/RHEL/Rocky/Alma (dnf4 and dnf5), Alpine (apk).

## Features

- **Live monitoring:** CPU, memory, swap, load, disks, network throughput, process count and uptime, every 30 s, with history charts for 1h/6h/24h/7d.
- **Live processes:** a `top`-style view per endpoint, refreshed every 2 s, with CPU, memory and disk read/write per process. Sort by any column and filter by name, user or command. It streams only while you have it open: it stops when you press Stop, leave the page or hide the tab, and the server ends it 30 s after the console stops asking.
- **Inventory:** OS, kernel, CPU, memory, IPs and agent version, plus tags for grouping.
- **Software inventory:** what is installed where, including on endpoints that are offline. The Software page lists every package and program with its versions and endpoint counts. Search by name and version, such as `openssl 3.0`, and open a result to see the endpoints. Each endpoint's page has its own list and says when it was collected.
  - Covers dpkg, rpm and apk packages, and Windows programs installed for all users.
  - Agents collect the list on start, every hour and after patching, and send it only when it has changed or the server doesn't have it.
- **CVE matching (off by default):** lists known vulnerabilities in installed packages, with severity, affected endpoints and the fixed version if there is one, across the fleet and per endpoint. See [CVE matching](#cve-matching).
- **Interact (questions):** ask every endpoint, or a filtered set, a question and get grouped answers in about a second. Examples: installed version of a package, matching packages, service status, listening ports, top processes, logged-in users, file exists, file SHA-256, reboot pending, uptime.
- **Patching:**
  - Each agent scans for updates on start, every 4 h, and on demand.
  - The Patching page groups missing updates across the fleet, with vendor severity and a security flag.
  - Deploy to one endpoint, a selection, or the whole fleet. Modes are *security only*, *all* or *selected packages*. Reboot policy is never, if required, or always.
  - Each endpoint gets only the selected updates that apply to it.
  - Endpoints with nothing to install are skipped.
  - apt never removes packages during a deployment. Packages that apt keeps back are upgraded on their own when that is safe. Otherwise the job fails and says why, for example that the upgrade would remove another package or that the package is held.
- **Agent updates:** endpoints whose agent differs from the build the server distributes are flagged. Update them from the endpoint list, an endpoint's page, or Settings. Each agent downloads the new build from the server, checks its SHA-256 and that it starts, replaces itself and restarts.
  - Bulk updates can roll out **in waves** of N endpoints. The next wave starts only when every agent in the current one has checked back in reporting the new build.
  - An agent that isn't back on the new build within 5 minutes counts as a failure, and reaching the failure limit you set halts the rollout, leaving the remaining endpoints on their current agent.
  - Offline endpoints wait for a later wave rather than stalling the rollout.
- **Server updates:** the console says when a new Ranium release is out and installs it from **Settings → Server updates**. If the new version doesn't start, the previous one is put back. See [Upgrading](#upgrading).
- **Schedules:** patch deployments and agent updates can run automatically, or once at a later time. Nothing is scheduled until you add it.
  - Repeat weekly on the days you choose, or monthly on a weekday such as the second Tuesday, in your time zone. Create one on the Schedules page, or pick a start time in any deploy or agent update dialog.
  - Target the whole fleet, an OS or a tag. The matching endpoints, the updates they need and the agent build are worked out when the schedule runs.
  - Online endpoints are scanned 15 minutes before a patch run, so updates released since their last scan are included. If scans are still going when the run is due, it waits for them, at most 10 minutes from when they started. *Run now* uses the latest scan instead.
  - Endpoints that don't come online within the start window are skipped. The window limits when installs start, not when they finish.
  - If the server is down at the scheduled time, the run starts late if the window is still open and is otherwise recorded as missed.
  - Endpoints still working on an earlier deployment of the same kind are left out. Patching and agent updates never run at the same time on one endpoint.
- **Actions:** every deployment, scan and reboot is tracked per endpoint, with live streaming output, status, cancel, and expiry for endpoints that stay offline.
- **Notifications:** push alerts to your iPhone, iPad or Mac through [brrr](https://brrr.now) when an endpoint goes offline, an action fails, a scan finds new security updates, a disk fills up, or CPU or memory usage stays high. See [Notifications](#notifications).
- **Fast dispatch:** agents long-poll the server, so jobs start within a second without opening any inbound port on the endpoint.

## Architecture

```
┌──────────────┐  HTTPS (agent → server only)   ┌──────────────────────────┐
│ ranium-agent │ ── enroll / checkin / poll ──► │ ranium-server            │
│  (service)   │ ◄────── jobs (long-poll) ───── │  REST API + web console  │
└──────────────┘ ── inventory / job results ──► │  SQLite (data/ranium.db) │
                                                └──────────────────────────┘
```

- `cmd/ranium-server`: one binary. The console is embedded, and storage is SQLite with no CGO.
- `cmd/ranium-agent`: a static binary with no runtime dependencies. It installs itself as a systemd unit, an OpenRC service on Alpine, or a Windows Service.
- `internal/agent/pkgmgr`: the `apt`, `dnf`, `apk` and `windows` backends. Windows drives the Windows Update Agent COM API through PowerShell, so it needs no extra modules.

## Install the server

On a Linux host with systemd or OpenRC, as root:

```sh
curl -fsSL https://raw.githubusercontent.com/cylexVEVO/ranium/main/install.sh | sudo sh
```

The script downloads the latest GitHub release and checks it against `SHA256SUMS`, then installs:

- `ranium-server` to `/usr/local/bin`
- the agent binaries to `/usr/local/share/ranium/agents`
- the `ranium-server` service, running as a `ranium` system user, with data in `/var/lib/ranium`

Settings are in `/etc/ranium/server.env`. On a first install the script prints the generated admin password.

### Upgrading

Open **Settings → Server updates** and press *Update*, or run the install script again. Either way the server and the agent binaries it distributes are replaced, and your data and settings are kept. Endpoints then show *Agent update*: select them, or use **Settings → Update agents…**, to roll the new agent out. Agents can also be updated by re-running their install command.

- Servers installed with v0.6.0 or earlier need the script run once more before they can be updated from the console.
- The server checks GitHub for a new release at start and every 6 hours. Set `RANIUM_UPDATE_REPO=off` to turn that off. Pre-releases are not offered.
- The server can't replace itself, because it runs as an unprivileged user. The script sets up a helper, `ranium-update`, that runs as root when an update is requested. It installs the latest release with that release's own installer, after checking it against `SHA256SUMS`.
- If the new server isn't up within a minute, the helper restores the previous server and agent binaries. The database is not rolled back.
- The log of the last console update is in `/var/lib/ranium-update/log`.

### Installer options

| Option | Effect |
|---|---|
| `--version v1.2.3` | install a specific release instead of the latest |
| `--listen :8443`, `--public-url https://…` | initial settings (first install only) |
| `--no-service` | install files only (containers, custom supervisors) |
| `--uninstall [--purge]` | remove it; `--purge` also deletes data and config |

Pass options after `sh -s --`, for example `... | sudo sh -s -- --version v0.1.0`.

### From source

Requires Go 1.26+.

```sh
make all                      # dist/ranium-server + agents for linux/windows × amd64/arm64
./dist/ranium-server --agents-dir dist --data data
```

## Enroll endpoints

On first start the server prints a generated `admin` password, or you can set one with `--admin-password` / `RANIUM_ADMIN_PASSWORD`. Open http://localhost:8080, go to **Settings** and copy an install command:

```sh
# Linux (apt / dnf / apk), as root
curl -fsSL http://SERVER:8080/install.sh | sudo sh -s -- <enroll-token>
# minimal Alpine without curl
wget -qO- http://SERVER:8080/install.sh | sh -s -- <enroll-token>
```

```powershell
# Windows, elevated PowerShell
& ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing 'http://SERVER:8080/install.ps1').Content)) -Token '<enroll-token>'
```

Or install manually: `ranium-agent install --server URL --enroll-token TOKEN`. Other agent commands are `run` (foreground), `scan` (print available updates), `uninstall` and `version`.

## Server options

| Flag | Env | Default | |
|---|---|---|---|
| `--listen` | `RANIUM_LISTEN` | `:8080` | listen address |
| `--data` | `RANIUM_DATA` | `./data` | SQLite directory |
| `--agents-dir` | `RANIUM_AGENTS_DIR` | `./dist` | agent binaries served to installers |
| `--public-url` | `RANIUM_PUBLIC_URL` | from request | URL put in install commands |
| `--tls-cert` / `--tls-key` | `RANIUM_TLS_CERT` / `_KEY` | | serve HTTPS directly |
| `--admin-password` | `RANIUM_ADMIN_PASSWORD` | | (re)set admin password at start |
| `--update-repo` | `RANIUM_UPDATE_REPO` | `cylexVEVO/ranium` | GitHub repository checked for new releases, or `off` |
| `--advisory-url` | `RANIUM_ADVISORY_URL` | OSV.dev's public export | Where CVE matching downloads advisories from. Nothing is downloaded until you turn it on |
| `--secure-cookies` | `RANIUM_SECURE_COOKIES=1` | | set behind a TLS proxy |
| `--checkin-interval` | | `30s` | metrics interval pushed to agents |
| `--metric-retention` | | `168h` | metric history kept |

## Notifications

Copy a webhook from the [brrr](https://brrr.now) app, paste it under **Settings → Notifications**, and press *Send a test*.

| Event | Default | Sent when |
|---|---|---|
| Endpoint offline | on | an endpoint hasn't checked in for 5 minutes (configurable), and again when it is back |
| Action failed | on | the first failure in a running action, and its result if more endpoints failed or expired or a rollout halted |
| Action finished | off | every endpoint in an action is done, whatever the outcome (questions excluded) |
| New security updates | on | a scan reports more security updates than the previous one |
| Disk almost full | on | a filesystem reaches 90%; it alerts again only after dropping below 85% |
| High CPU usage | on | CPU averages 90% or more over 10 minutes; it alerts again only after the average drops below 80% |
| High memory usage | on | the same, for memory |

- Only changes are reported: connecting a webhook doesn't alert about endpoints that are already offline, disks that are already full or usage that is already high.
- Changes seen at the same time are combined into one message per event.
- After the server starts, offline alerts wait for the offline time, so its own downtime doesn't raise any.
- Tapping a notification opens the console if `--public-url` is set.
- The server needs outbound HTTPS to `api.brrr.now`. Failed deliveries are retried for about 20 minutes.

## CVE matching

Turn it on under **Settings → CVE matching**. The server then downloads the distributions' own security advisories, as republished by [OSV.dev](https://osv.dev), and compares them with the software inventory. Results are under **Software → CVEs** and on each endpoint's page.

| Endpoint | Covered |
|---|---|
| Ubuntu | Yes, including CVEs without a fix, and fixes that need Ubuntu Pro (marked as such) |
| Debian 12 and later | Yes, including CVEs without a fix |
| Alpine, AlmaLinux, Rocky Linux | Yes, but only CVEs that the distribution has fixed. It doesn't publish the others |
| Releases past their end of life | Older CVEs only, with a warning |
| Fedora, and testing or rolling releases such as Debian sid and Alpine edge | No: there are no advisories for them |
| Red Hat Enterprise Linux | No: advisories are per product stream, which can't be told from the installed packages |
| Windows | No: matching programs to CVEs by name would be guesswork. Windows Update still reports missing security updates |

Anything not covered is shown as *not covered*, never as having no vulnerabilities.

- **Matching** uses the distribution's advisories and version ordering, so a backported fix counts as fixed even though the upstream version looks old.
- **Severity** is the distribution's own rating if it has one, and otherwise the CVSS 3 score. CVEs that only have a CVSS 4 score, or none, are *not rated*. AlmaLinux and Rocky Linux rate an advisory as a whole, so all its CVEs share that rating.
- **Downloads:** only for distributions your endpoints run. The first one is about 1 GB for Ubuntu, 100 MB for Debian and 10 MB for each of the others. It is unpacked as it arrives, not stored; what is kept takes about 100 MB for everything. After that the server checks once a day and downloads only the records that changed.
- **Failures:** Settings shows when each distribution was last refreshed and any error. The previous data stays in use, and the server tries again every hour.
- **Without internet access**, copy `<distribution>/all.zip` from `https://osv-vulnerabilities.storage.googleapis.com` for `Alpine`, `AlmaLinux`, `Rocky Linux`, `Debian` and `Ubuntu` to an internal web server, and set `--advisory-url` to it. The web server must support range requests and send an `ETag`, as nginx and Apache do.
- **Limits:**
  - Older kernels that are still installed are listed too, until they are removed. Matching looks at what is installed, not at what is running.
  - Packages from other vendors are left out on AlmaLinux and Rocky Linux, and counted on the endpoint's page. dpkg doesn't record where a package came from, so a package from a PPA or another repository is matched as if it were the distribution's.
  - Ubuntu's FIPS packages aren't covered.
- Turning it off deletes the downloaded data.

## Security notes

- **Use HTTPS in production.** Pass `--tls-cert/--tls-key` or put the server behind a TLS-terminating proxy and set `--public-url https://…` and `--secure-cookies`. Over plain HTTP, agent tokens and console sessions travel in the clear.
- Agents enroll with a shared token (rotatable in Settings) and then get a per-endpoint credential. Only its SHA-256 hash is stored on the server.
- The agent runs as root/SYSTEM but only executes a fixed set of job types: scan, patch, reboot and the built-in sensors. **There is no arbitrary command execution.** Package names from the server are validated before being passed to the package manager.
- The console can start a server update but not choose what is installed: the root helper always takes the latest release from the repository `install.sh` was run for, and reads nothing the server wrote.
- Agents report the name, version, architecture, source package and publisher of installed software. It is stored in the server's database until the endpoint is removed, and is never sent anywhere else.
- CVE matching, once turned on, makes the server download files from `osv-vulnerabilities.storage.googleapis.com` (Google Cloud Storage) or your `--advisory-url`. Matching happens on the server and the software list is not sent, but the requests show which of the five supported distributions you run. The files are checked for size and integrity, and only text is taken from them.
- Notifications send hostnames, mount points and action names to brrr. The webhook secret is stored unencrypted in the server's database, and the console never shows it again after it is saved.
- Console: bcrypt password, HttpOnly SameSite=Strict session cookie, a CSRF header on state-changing requests, login rate limiting, and a strict CSP.

## Notes per platform

- **apt:** "security" means updates from a `*-security` suite. Upgrades use `apt-get upgrade --with-new-pkgs` with existing config files kept. Reboot-required comes from `/var/run/reboot-required`.
- **dnf:** severity comes from `updateinfo` advisories. Security mode uses `dnf upgrade --security`. Reboot detection uses `dnf needs-restarting -r`, falling back to a kernel comparison.
- **apk:** Alpine publishes no security metadata, so security-only deployments skip Alpine endpoints. Use *all* or *selected*. Reboot detection compares the running kernel with the installed `linux-<flavor>` package.
- **Windows:** updates come from Windows Update / WSUS as configured on the machine. Severity is the MSRC rating. The security flag covers *Security Updates* and *Critical Updates*.

**Software inventory** uses `dpkg-query`, `rpm` or `apk list`. On Windows it reads the machine-wide uninstall keys in the registry (64-bit and 32-bit), not `Win32_Product`, which can trigger repairs. Programs installed for a single Windows user, Store apps, snaps, flatpaks, containers and language packages such as pip or npm are not listed.

## Development

```sh
make test     # go vet (linux + windows) and unit tests (package-manager output parsers, collector)
make release  # dist/: linux servers, all four agents and SHA256SUMS
```

The GitHub Actions workflow (`.github/workflows/build.yml`) runs on every push and pull request:

- It runs the tests on Linux and Windows and shellchecks `install.sh`.
- It builds every target and uploads the binaries as a workflow artifact.

Pushing a tag such as `v0.1.0` also publishes a GitHub release with the binaries, `install.sh` and `SHA256SUMS`. Tags with a hyphen (`v0.2.0-rc1`) become pre-releases. The installer's default "latest" ignores pre-releases.
