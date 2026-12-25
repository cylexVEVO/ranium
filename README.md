<img src="assets/icon.svg" width="64" height="64" alt="">

# Ranium

Endpoint monitoring and patch management, in the spirit of Tanium: a central server with a web console, and a small agent on every machine that reports live stats, answers questions across the fleet in seconds, and installs updates on demand.

**Supported endpoints:** Windows (Windows Update), Debian/Ubuntu (apt), Fedora/RHEL/Rocky/Alma (dnf4 and dnf5), Alpine (apk). MikroTik routers, UniFi access points and switches, and other devices with SNMP are monitored through an agent near them. See [Network devices](#network-devices).

## Features

- **Live monitoring:** CPU, memory, swap, load, disks, network throughput, process count and uptime, every 30 s, with history charts for 1h/6h/24h/7d.
- **Live processes:** a `top`-style view per endpoint, refreshed every 2 s, with CPU, memory and disk read/write per process. Sort by any column and filter by name, user or command. It streams only while you have it open: it stops when you press Stop, leave the page or hide the tab, and the server ends it 30 s after the console stops asking.
- **Inventory:** OS, kernel, CPU, memory, IPs and agent version, plus tags for grouping.
- **Software inventory:** what is installed where, including on endpoints that are offline. The Software page lists every package and program with its versions and endpoint counts. Search by name and version, such as `openssl 3.0`, and open a result to see the endpoints. Each endpoint's page has its own list and says when it was collected.
  - Covers dpkg, rpm and apk packages, and Windows programs installed for all users.
  - Agents collect the list on start, every hour and after patching, and send it only when it has changed or the server doesn't have it.
- **CVE matching (off by default):** lists known vulnerabilities in installed packages, with severity, affected endpoints and the fixed version if there is one, across the fleet and per endpoint. Endpoints without advisories of their own show likely CVEs. See [CVE matching](#cve-matching).
- **Hardening:** finds settings that weaken an endpoint's security, such as SSH logins with a password, a firewall that is off or files that any user can change. Each finding says what was found, why it matters and how to fix it, and can be accepted as a known risk. See [Hardening](#hardening).
- **Interact (questions):** ask every endpoint, or a filtered set, a question and get grouped answers in about a second. Examples: installed version of a package, matching packages, service status, listening ports, top processes, logged-in users, file exists, file SHA-256, reboot pending, uptime.
- **Patching:**
  - Each agent scans for updates on start, every 4 h, and on demand.
  - The Patching page groups missing updates across the fleet, with vendor severity and a security flag.
  - Deploy to one endpoint, a selection, or the whole fleet. Modes are *security only*, *all* or *selected packages*. Reboot policy is never, if required, or always.
  - Each endpoint gets only the selected updates that apply to it.
  - Endpoints with nothing to install are skipped.
  - Deployments can roll out **in waves**, so a bad update stops early. See [Patching in waves](#patching-in-waves).
  - apt never removes packages during a deployment. Packages that apt keeps back are upgraded on their own when that is safe. Otherwise the job fails and says why, for example that the upgrade would remove another package or that the package is held.
- **Patch rules:** keep updates from being installed, by package name with `*` as a wildcard (`postgresql*`) or Windows KB, on the whole fleet, an OS or a tag.
  - *Never install* excludes matching updates. *Wait before installing* holds them until they are N days old, optionally letting security updates through.
  - A held version can be approved early. An exclusion always wins over an approval.
  - Rules apply to every deployment and schedule, in every mode. The Patching and endpoint pages, the deploy dialog and the action page say what is left out and by which rule. See [Patch rules](#patch-rules).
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
  - Endpoints still working on an earlier deployment of the same kind are left out. Patching, agent updates and reboots never run at the same time on one endpoint. Agent updates and reboots also wait for the health check of a patch rollout; a reboot that has waited for an hour expires.
- **Actions:** every deployment, scan and reboot is tracked per endpoint, with live streaming output, status, cancel, and expiry for endpoints that stay offline.
- **Notifications:** push alerts to your iPhone, iPad or Mac through [brrr](https://brrr.now) when an endpoint goes offline, an action fails, a scan finds new security updates, a disk fills up, or CPU or memory usage stays high. See [Notifications](#notifications).
- **Network devices:** routers, access points and switches show up as endpoints, with a traffic chart per interface. RouterOS can be updated and restarted from the console. See [Network devices](#network-devices).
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
- `internal/agent/devices`: polls devices that can't run an agent, over the RouterOS REST API, the UniFi Network API or SNMP.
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
| `--trusted-proxies` | `RANIUM_TRUSTED_PROXIES` | | addresses or CIDR ranges of your reverse proxies, such as `127.0.0.1,::1` |
| `--checkin-interval` | | `30s` | metrics interval pushed to agents |
| `--metric-retention` | | `168h` | metric history kept |

## Patching in waves

Choose *Rollout: In waves, with health checks* in a deploy dialog or a patch schedule. Without it, all endpoints are patched at once.

| Option | |
|---|---|
| Endpoints per wave | how many endpoints are patched at a time |
| Failure limit | this many failed endpoints halt the rollout; the default is 1 |
| Canary tag | endpoints with this tag go first, all at once, as their own stage |
| Wait between waves | up to 24 hours, counted from when the wave was verified |
| Services | up to 10 names that must be running after patching |

The next wave starts once every endpoint in the current one is verified and the wait is over. The action page shows the wave and what the rollout is waiting for.

**Health check.** An endpoint is healthy once it has checked in again after the job finished.

- If the job reboots it, only a check-in from after the reboot counts. The server tells by the endpoint's uptime, or by its boot time in LXC containers.
- An endpoint fails if the installation fails, if it doesn't check in within 10 minutes (60 with a reboot), or if a listed service isn't running 5 minutes after it is back. With a `--checkin-interval` over 90 seconds, the limits are at least three intervals.
- **A service that doesn't exist on an endpoint counts as not running, so the endpoint fails.** That catches misspelt names and services an update removed. If endpoints run different services, deploy to them separately, for example by tag.

**Patch rules** are applied before the waves are planned, and again to endpoints still waiting for a wave when a rule or approval changes. If all canaries are left out because their agents are too old to enforce the rules, the deployment is refused.

**Halting.** At the failure limit, endpoints that haven't started are not patched, and the action's note says which endpoints failed and why. Installs already running finish.

**Canaries.** No other endpoint is patched until a canary is healthy.

- If all canaries fail or drop out, the rollout halts even below the failure limit.
- If all canaries are offline, it waits for one. If only some are, those join a later wave.
- If no targeted endpoint has the tag, the deployment is refused. If the tagged ones need no updates, for example because an earlier run patched them, the waves start right away.

**Offline endpoints** wait for a later wave. One that goes offline before picking up its job is skipped after 10 minutes and doesn't count as a failure.

**Start window.** A schedule's start window covers all waves: no install starts after it closes, and health checks of endpoints already patched still finish. Endpoints not reached by then expire, and the action's note says how many. The next run picks them up if they still need updates. Pick a window long enough for all waves and waits. A wait as long as the window is refused, because only the first wave would run. Deployments started right away have 7 days plus the waits between waves, at most 30 days.

**Older agents** work without an update. They don't report whether they are rebooting, so the server reads that from the job's output. An agent that can't check services fails the check, with a note to update it.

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
- Offline alerts can be turned off for machines that go offline all the time, such as laptops: use the menu on the endpoint's page, or select several under **Endpoints** and press *Offline alerts…*. Neither the offline nor the back online message is sent for them. Their other notifications are, and the console still shows them as offline.
- Turning offline alerts off silences an outage that is already going on, including a message still waiting to be retried. Turning them on applies from the next time the endpoint goes offline: one that is offline at that moment isn't reported, and neither is its return.
- After the server starts, offline alerts wait for the offline time, so its own downtime doesn't raise any.
- Tapping a notification opens the console if `--public-url` is set.
- The server needs outbound HTTPS to `api.brrr.now`. Failed deliveries are retried for about 20 minutes.

## Patch rules

Create rules on the **Patching** page. Without any, deployments install everything they ask for.

**Age.** A hold counts from when any endpoint first reported that version to this server, not from when the vendor published it.

- A newer version starts over, and needs its own approval.
- Updates already known when a server is upgraded to a version with patch rules count as first seen at the scan that listed them; if several endpoints list one, the oldest of their latest scans counts.
- A version's age and approval are forgotten once no endpoint has listed it for 30 days, so a failed or empty scan doesn't restart the clock.

**When rules are applied.** Rules are applied when a deployment starts, which for schedules is when they run. When a rule or approval changes, deployments that endpoints haven't picked up yet are checked again:

- Updates that are now blocked are taken out. A job with nothing left to install is cancelled and says why.
- Deployments of all or security updates also pick up what is no longer blocked. Hand-picked updates that were taken out, and endpoints that were left out or cancelled, are not brought back: deploy again.
- Installations that are already running are not affected. Changing an endpoint's tags only affects later deployments.

**Enforcement.** The server works out what to leave out, and the agent checks again against a fresh scan just before installing. That covers updates published in the meantime, and excluded or held packages that another update depends on. An update that needs a blocked package is left out too; if you picked it by hand, the job fails and says so. Nothing is changed permanently: no holds, pins or configuration are left on the endpoint, even after a crash.

| | How the agent enforces rules |
|---|---|
| apt | Blocked packages get a negative pin in a temporary preferences file used for that run only. It takes precedence over your own pins, which otherwise still apply. |
| dnf | `--exclude` for that run, with `best=False` so that only what depends on a blocked package is skipped. |
| apk | apk has no temporary exclusion, so every upgrade is simulated first and updates that would change a blocked package are left out. |
| Windows | Exactly the update IDs the server allowed are installed. Updates released since the last scan wait for the next deployment. |

- **Agents from before patch rules** can't do this on Linux. If any rule covers such an endpoint, it is left out of patch deployments, and the console says so, until its agent is updated. Windows endpoints work with any agent version.
- A hold applies to updates of installed packages. A new package that an update brings in as a dependency has no age and is not held, but exclusions do apply to it.
- Rules only cover what Ranium installs, not updates made by hand or by other tools such as unattended-upgrades.

## CVE matching

Turn it on under **Settings → CVE matching**. The server then downloads the distributions' own security advisories, as republished by [OSV.dev](https://osv.dev), and compares them with the software inventory. Results are under **Software → CVEs** and on each endpoint's page.

| Endpoint | Covered |
|---|---|
| Ubuntu | Yes, including CVEs without a fix, and fixes that need Ubuntu Pro (marked as such) |
| Debian 12 and later | Yes, including CVEs without a fix |
| Alpine, AlmaLinux, Rocky Linux | Yes, but only CVEs that the distribution has fixed. It doesn't publish the others |
| Releases past their end of life | Older CVEs only, with a warning |
| Fedora, and testing or rolling releases such as Debian sid and Alpine edge | Only [likely CVEs](#likely-cves): there are no advisories for them |
| Red Hat Enterprise Linux | Only [likely CVEs](#likely-cves): advisories are per product stream, which can't be told from the installed packages |
| Windows | No: matching programs to CVEs by name would be guesswork. Windows Update still reports missing security updates |

Anything not covered is shown as *not covered*, never as having no vulnerabilities.

- **Matching** uses the distribution's advisories and version ordering, so a backported fix counts as fixed even though the upstream version looks old.
- **Severity** is the distribution's own rating if it has one, and otherwise the CVSS 3 score. CVEs that only have a CVSS 4 score, or none, are *not rated*. AlmaLinux and Rocky Linux rate an advisory as a whole, so all its CVEs share that rating.
- **Group by package** lists each source package with its number of CVEs instead, in the CVE list and on each endpoint. Click one to see its CVEs.
- **Downloads:** only for distributions your endpoints run. The first one is about 1 GB for Ubuntu, 100 MB for Debian and 10 MB for each of the others. It is unpacked as it arrives, not stored; what is kept takes about 100 MB for everything. After that the server checks once a day and downloads only the records that changed.
- **Deploying a fix:** *Deploy fix…* on a CVE's page opens the deploy dialog with the updates that contain the fix and the endpoints that need them. Patch rules, waves and start times work as in any deployment.
  - It uses the updates from each endpoint's latest scan. Endpoints it can't fix are listed with the reason, such as a CVE that is only [likely](#likely-cves), no published fix, a fix that needs Ubuntu Pro, or no matching update in the scan.
  - A fixed kernel only takes effect after a restart. The old one stays listed until it is removed, which Ranium doesn't do.
- **Failures:** Settings shows when each distribution was last refreshed and any error. The previous data stays in use, and the server tries again every hour.
- **Without internet access**, copy `<distribution>/all.zip` from `https://osv-vulnerabilities.storage.googleapis.com` for `Alpine`, `AlmaLinux`, `Rocky Linux`, `Debian` and `Ubuntu` to an internal web server, and set `--advisory-url` to it. The web server must support range requests and send an `ETag`, as nginx and Apache do.
- **Limits:**
  - Older kernels that are still installed are listed too, until they are removed. Matching looks at what is installed, not at what is running.
  - Packages from other vendors are left out on AlmaLinux and Rocky Linux, and counted on the endpoint's page. dpkg doesn't record where a package came from, so a package from a PPA or another repository is matched as if it were the distribution's.
  - Ubuntu's FIPS packages aren't covered.
- Turning it off deletes the downloaded data.

### Likely CVEs

An endpoint that isn't covered is compared with the advisories of the distributions your other endpoints run. If one of those has shipped the same version of a package and lists a CVE for it, the CVE is marked *likely*, with the name of that distribution. This is on by default once CVE matching is, and can be turned off under **Settings → CVE matching**.

- "Same version" means the upstream version, such as 3.0.13, of the same package. Common packages that distributions name differently, such as `apache2` and `httpd`, are recognized; the list is in `internal/server/pkgnames.go`. Others aren't found.
- Kernels are matched too (`linux`, `kernel`, `linux-lts`), if both are at the same point release, such as 6.12.48. The kernels of RHEL and Ubuntu always say x.y.0, whatever they contain, so they are only compared with close relatives.
- Distributions list thousands of CVEs for a kernel, so the likely ones are summed up in one line, in the CVE list and on each endpoint. *Show* lists them, and so does a search.
- Close relatives, such as RHEL and AlmaLinux 9, or Linux Mint and Ubuntu, number their builds alike. Then the whole version is compared, so a build that has the fix isn't listed, and more distant distributions aren't used for that package.
- Between other distributions this can be wrong: they often fix a CVE without changing the upstream version. Check the distribution's own security pages.
- A fix in a distribution's first package of an upstream version, such as 6.12.48-1, is taken to have come with that version, so other builds of 6.12.48 aren't listed. Now and then the distribution added the patch itself, and then a real CVE is missed.
- Likely CVEs are never counted as confirmed, and don't say that an update is available.
- It needs at least one covered endpoint, since only those distributions' advisories are downloaded. Windows is left out.

## Hardening

Agents check their endpoint's configuration shortly after they start, every hour, and when you press *Check now* on its page or *Check all endpoints* on the **Hardening** page. Ranium only reports: it never changes a setting.

| | Checks |
|---|---|
| All | services that often have no password (Redis, MongoDB, the Docker API and others) and unencrypted ones (Telnet, FTP) listening on the network, Secure Boot, whether the agent reaches the server over verified HTTPS |
| Linux | SSH (root and password logins, empty passwords, outdated algorithms), accounts without a password or with user ID 0, outdated password hashes, sudo and doas rules without a password, access to password and key files, files run by root that others can change, setuid shells and interpreters, sticky bits, the Docker socket, firewall, kernel settings, SELinux or AppArmor, unsigned package repositories |
| Windows | firewall, virus protection, SMB 1 and signing, Remote Desktop without NLA, User Account Control, guest account, stored logon password, WDigest, LM and NTLMv1, LSA protection, elevated installers, BitLocker (workstations only) |

- A check that can't be completed is shown as *couldn't check* with the reason, never as passed.
- **Accepting a finding** on an endpoint covers what it lists at that moment. If something else turns up in the same check, it is a problem again. A check can also be accepted for all endpoints, whatever it finds.
- The dashboard counts endpoints with critical or high findings that aren't accepted.
- **Limits:** the firewall check only sees the endpoint's own firewall and looks for rules that drop incoming connections by default. The checks for listening services can't tell whether a password is set. SSH `Match` blocks are checked one at a time, not in combination. Kernel settings, SELinux, AppArmor and Secure Boot are skipped in containers, which share them with the host.
- Agents from before this feature need updating first.

## Network devices

Routers, access points and switches can't run the agent. An agent on an always-on machine that can reach them polls them instead, and the server never connects to them itself. Add one with **Add network device** on the Endpoints page, or under **Settings → Network devices**. No extra agent is needed, but it has to be up to date.

| | MikroTik (RouterOS 7) | UniFi | Any device with SNMP |
|---|---|---|---|
| Connects to | the router, over HTTPS | the UniFi console or controller, over HTTPS; one connection adds all its devices | the device, over SNMP v2c or v3 |
| CPU, memory, traffic, uptime | yes | yes | if the device provides them |
| Traffic per interface | yes | no | yes |
| Clients and radios | no | yes | clients, on UniFi access points |
| Update check | yes | only that there is an update | no |
| Install updates | yes, with RouterBOOT firmware | no, use the UniFi application | no |
| Restart | yes | yes | no |

- **MikroTik:** turn on the `www-ssl` service, which needs a certificate, and create a user for Ranium. Its group needs the policies `read,api,rest-api` for monitoring, also `write,policy` to check for updates, and also `reboot` to install them or restart. For example:

  ```
  /user group add name=ranium policy=read,write,policy,reboot,api,rest-api
  /user add name=ranium group=ranium password=...
  ```

- **UniFi:** needs UniFi Network 9 or later. Create an API key in UniFi Network under Settings → Control Plane → Integrations. An access point without a controller can be added with SNMP.
- **Updates and restarts** are off until you allow them for the connection. Without that, Ranium only reads.
  - Updating RouterOS always restarts the router and cuts off what is behind it. So routers are only updated or restarted when you select them or target MikroTik endpoints, not by an action for all endpoints or a tag. They are also left out when a deployment never reboots.
  - The job waits until the router is back and checks the version it runs. It fails if that takes over 15 minutes.
  - If the router's update channel only offers an older version than the installed one, that isn't shown as an update.
  - Patch rules, schedules and waves apply to routers too. RouterOS updates carry no security flag, so *security only* never installs them.
- **Alerts:** a device counts as offline once the agent has had no answer from it for the set time. If the agent itself goes offline, you get one alert for it and none for the devices behind it.
- **Limits:** hardening checks, software lists and CVE matching don't cover network devices. At most 128 interfaces are kept per device.

## Security notes

- **Use HTTPS in production.** Pass `--tls-cert/--tls-key` or put the server behind a TLS-terminating proxy and set `--public-url https://…` and `--secure-cookies`. Over plain HTTP, agent tokens and console sessions travel in the clear.
- **Behind a proxy, also set `--trusted-proxies`.** Failed logins are limited per client address, taken from `X-Forwarded-For` if the request comes from a trusted proxy. Without it all clients share the proxy's address, so anyone's failed logins block yours. The proxy must add to or set that header: Caddy does by default, nginx needs `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.
- Agents enroll with a shared token (rotatable in Settings) and then get a per-endpoint credential. Only its SHA-256 hash is stored on the server.
- The agent runs as root/SYSTEM but only executes a fixed set of job types: scan, patch, reboot, agent update, configuration check and the built-in sensors. **There is no arbitrary command execution.** Package names and patch rule patterns from the server are validated before being passed to the package manager.
- The console can start a server update but not choose what is installed: the root helper always takes the latest release from the repository `install.sh` was run for, and reads nothing the server wrote.
- Agents report the name, version, architecture, source package and publisher of installed software. It is stored in the server's database until the endpoint is removed, and is never sent anywhere else.
- Hardening results contain account names, file paths, repository addresses (without passwords) and listening services, but never a password or hash. They are stored in the server's database until the endpoint is removed, and show where an endpoint is weak: protect the console and backups of the database accordingly.
- CVE matching, once turned on, makes the server download files from `osv-vulnerabilities.storage.googleapis.com` (Google Cloud Storage) or your `--advisory-url`. Matching happens on the server and the software list is not sent, but the requests show which of the five supported distributions you run. The files are checked for size and integrity, and only text is taken from them.
- Notifications send hostnames, mount points and action names to brrr. The webhook secret is stored unencrypted in the server's database, and the console never shows it again after it is saved.
- Credentials of network devices are encrypted for the chosen agent when you save them. The server keeps only the encrypted form, and the agent refuses to use it for another address. The key is in the agent's config file, so protect that machine. If the agent is reinstalled, enter the credentials again.
- A self-signed certificate of a router or controller is accepted on the first connection. If it changes later, the agent stops connecting until you enter the credentials again. SNMP v2c isn't encrypted; prefer v3.
- Console: bcrypt password, HttpOnly SameSite=Strict session cookie, a CSRF header on state-changing requests, login rate limiting, and a strict CSP. Changing the password signs out all other sessions.
- Stopping the agent, or removing its endpoint in the console, lets a running installation finish. On Linux the agent adds a service override for that, which allows 30 minutes (`ranium-agent.service.d` for systemd, `/etc/conf.d/ranium-agent` for OpenRC).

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
