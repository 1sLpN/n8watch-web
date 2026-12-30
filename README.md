# n8watch-web

<p align="center"><img src="core/assets/n8watch-banner.png" alt="n8watch – scans while you sleep · read-only network audit · again and again" width="900"></p>

<p align="center"><a href="https://github.com/1sLpN/n8watch-web/actions/workflows/ci.yml"><img src="https://github.com/1sLpN/n8watch-web/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a> <img src="https://img.shields.io/badge/license-AGPL--3.0-56e0bf?style=flat-square&labelColor=0a0e16" alt="License: AGPL-3.0"> <img src="https://img.shields.io/badge/python-3.13-57b8ff?style=flat-square&labelColor=0a0e16" alt="Python 3.13"></p>

n8watch-web is a read-only internal network and Active Directory audit with a web console, for a dedicated Kali Linux scanner host. It checks a fixed scope on a schedule or on demand for well-known weaknesses (SMB and LDAP signing, AD CS ESC1/6/8/16, cleartext services, legacy protocols, end-of-life systems …) and shows the current state of your network in the browser: findings, hosts, trend and fixes. The hardened n8watch core is included.

It is meant for continuous, long-term monitoring by a team – not just in the gap between two penetration tests: re-check a host right after the fix, document accepted risks with an expiry date, and see what stuck, what came back and which new host has the same old problem. Sign-in works with Microsoft Entra ID and/or local accounts, and marks, scans and sign-ins end up in an audit log.

This repository is the managed server product: the core in `core/` is the security-reviewed version (authentication allowlist, verified LDAPS with channel binding, protected install path, pinned tools, release gates – see [core/docs/HARDENING.md](core/docs/HARDENING.md)). It is tested and released together with the console – and it also works on its own: to run only the scanner (command line or timer, HTML reports as files), choose *Scanner only* in `sudo ./setup.sh` or see [core/README.md](core/README.md).

The console imports the core's `result.json` files read-only and uses its modules (`scoring`, `changes`, `history`, `report.why`).

**Features:** import into SQLite and the web UI · marks (reviewed / accepted risk) with audit log · scans on demand (worker) and auto-import · sign-in with Microsoft Entra ID and/or local accounts (password + authenticator app) · audit trail to the SIEM (syslog) · own views of the current state · weekly reports by e-mail · removing devices.

## Installation

You need a **Kali Linux** (or another Debian-based) machine inside the network you want to audit – a VM is fine –,
root rights there, and a **domain user without admin rights** for n8watch. Everything else (packages, folders,
services) is set up by the wizard.

**1 · Get the release and check it**

```bash
# download n8watch-web.zip and n8watch-web.zip.SHA256SUMS from the latest release, then:
sha256sum -c --ignore-missing n8watch-web.zip.SHA256SUMS      # must print: n8watch-web.zip: OK
unzip -q n8watch-web.zip -d ~/tools && cd ~/tools/n8watch-web
```

**2 · Run the wizard**

```bash
sudo ./setup.sh
```

Choose *New installation* and one of four kinds:

| Kind | For | You get |
|---|---|---|
| **Production server** (recommended) | a scanner VM for a team | HTTPS with your certificate, sign-in with Microsoft Entra ID and/or local accounts; schedule, SIEM and firewall under *Optional setup* |
| **Quick test** | trying it out on one machine | self-signed certificate, local accounts, no firewall |
| **SSH tunnel only** | one admin on a machine nobody else uses | console on `127.0.0.1`, reached with `ssh -L` – no web server, no sign-in |
| **Scanner only** | no web console | scans from the command line or by timer, HTML reports as files ([core/README.md](core/README.md)) |

The wizard then asks for what it needs – domain and domain controller, the networks to scan and to leave out, the
audit account, for a server the host name and the certificate – and shows what it is doing. Finished steps are
detected, so it is safe to run it again.

**3 · Sign in and scan**

Open `https://<host name>` (the quick test: `https://n8watch.test`), sign in, and start the first scan on the
*Scans* page – or wait for the schedule. Local accounts are created in the wizard (*Local accounts*), never in the web.

### Updating

Configuration, results, database, accounts and sign-in stay as they are; the wizard backs up the installed code first.

1. **Wait until no scan is running** – page *Scans*: *Queue* empty and no "running" under *Scheduled*. A scan that runs
   during the update can end half old, half new, and a running console job is marked as failed.
   Recommended: **take a snapshot of the VM now.** The rollback of the wizard restores only the program folders, not the
   database, which a new version may have changed.
2. **Download the latest release from GitHub, check it and unpack it into a new folder:**

   ```bash
   cd ~
   curl -fLO https://github.com/1sLpN/n8watch-web/releases/latest/download/n8watch-web.zip
   curl -fLO https://github.com/1sLpN/n8watch-web/releases/latest/download/n8watch-web.zip.SHA256SUMS
   grep ' n8watch-web.zip$' n8watch-web.zip.SHA256SUMS | sha256sum -c      # must print: n8watch-web.zip: OK
   rm -rf ~/tools/n8watch-web-new && mkdir -p ~/tools/n8watch-web-new
   unzip -q n8watch-web.zip -d ~/tools/n8watch-web-new && cd ~/tools/n8watch-web-new/n8watch-web
   ```

   No access to GitHub from the scanner? Download both files on another computer from the
   [latest release](https://github.com/1sLpN/n8watch-web/releases/latest), copy them to the home folder (`scp`) and leave out the
   two `curl` lines.

3. **Run the wizard from that folder:** `sudo ./setup.sh` → *Update to this release / roll back* → *update the
   installation to this release*. It always installs the release of the folder it was started from.
4. **Check:** `systemctl is-active n8web-worker n8web-web apache2` (three times `active`; *Scanner only*: nothing to check), then reload the console
   (Ctrl+F5). The footer shows the installed version and build; the header of the wizard shows the version of its release folder.

Something wrong? The same menu → *roll back to a backup* restores the program folders of the previous version. To get the database back
as well, return to the VM snapshot; scans and marks made since then are lost.

**Status and removal:** `sudo ./setup.sh` → *Status & checks*; remove everything with `sudo ./uninstall.sh` (archives
the data first, `--dry-run` shows what it would do).

Every step by hand, Entra ID app registration, certificates and firewall: [docs/INSTALL.md](docs/INSTALL.md).
What protects console, worker and core: [docs/HARDENING.md](docs/HARDENING.md); reporting a vulnerability:
[SECURITY.md](SECURITY.md).

## Screenshots

All screenshots show demo data from the self-test (`tools/make-demo.py`) – invented host names and addresses.

**Sign-in** – Microsoft Entra ID and/or local accounts; local accounts ask for the code of the authenticator app in a second step.

<p align="center"><img src="docs/screenshots/login.png" alt="Sign-in page (Sign in with Microsoft, or user and password) and the second step with the authenticator code" width="720"></p>

**Current state** – the latest result per device and check: exposure score, groups, coverage, every check as a tile.

<p align="center"><img src="docs/screenshots/state.png" alt="Current state: exposure score, groups and check tiles" width="100%"></p>

**Large window** – a finding at a glance: risk, fix, number of affected entries over time; more tabs for the affected entries with evidence, the fix step by step and the history. Opens with *open large* in the side panel or a double click on the finding.

<p align="center"><img src="docs/screenshots/window.png" alt="Large window of a finding: risk, fix, affected entries over time" width="100%"></p>

**Hosts** – open findings per host as a list or as tiles grouped by network, OS or severity; filters for open, critical, clean, new, re-checked, not seen and removed hosts; several hosts can be removed at once.

<p align="center"><img src="docs/screenshots/hosts.png" alt="Host list with filters, findings per host and bulk removal" width="100%"></p>

**Host page** – all findings of one host as tiles; the panel shows evidence, comparison, fix, history and marks. Re-check or remove the device right from the header.

<p align="center"><img src="docs/screenshots/host.png" alt="Host page with finding tiles and detail panel" width="100%"></p>

**Runs & trend** – key figures and the exposure score per run and group over 4 weeks, 8 weeks, 6 months or all runs.

<p align="center"><img src="docs/screenshots/trend.png" alt="Runs and trend: key figures and exposure score per run" width="100%"></p>

<details>
<summary><b>More screenshots</b> – host tiles, findings, finding page, scans, active checks, scan profiles, own view, report by e-mail, audit log</summary>

**Own view** – a part of the current state; the score stays the one of the whole network

<p align="center"><img src="docs/screenshots/views.png" alt="Creating a view: checks by topic, severity, networks and blocks" width="100%"></p>

**Host tiles** grouped by network

<p align="center"><img src="docs/screenshots/hosts-tiles.png" alt="Host tiles grouped by network" width="100%"></p>

**Findings** – every check of the current state with status filter, Δ against the previous full run and points

<p align="center"><img src="docs/screenshots/findings.png" alt="Finding list with status, Δ and points" width="100%"></p>

**Finding page** – every affected device with evidence (tool output or directory value, command, time), marks, fix and trend

<p align="center"><img src="docs/screenshots/finding.png" alt="Finding page with affected devices, mark, fix and trend" width="100%"></p>

**Scans** – re-check single hosts or the whole scope (operators only)

<p align="center"><img src="docs/screenshots/scans.png" alt="Scans page: new scan and last scans" width="100%"></p>

**Active checks** – which checks run at all, with reasons, templates and what a change means for the full scan

<p align="center"><img src="docs/screenshots/checks.png" alt="Active checks: switches per check, templates and a preview of the change" width="100%"></p>

**Scan profiles** – your own selection of checks, targets and schedule

<p align="center"><img src="docs/screenshots/profiles.png" alt="Scan profiles: checks, targets, steps and schedule of a profile" width="100%"></p>

**Report by e-mail** – preview of the e-mail and of the full report

<p align="center"><img src="docs/screenshots/report.png" alt="Report by e-mail: e-mail with key numbers and the full report" width="100%"></p>

**Audit** – every mark, scan and sign-in, optionally forwarded to the SIEM

<p align="center"><img src="docs/screenshots/audit.png" alt="Audit log with active marks" width="100%"></p>

</details>

## What you get

| Page | Content |
|---|---|
| **Current state** (start page) | The current state of the network, rendered by n8watch's own report code, so it looks exactly like the HTML report. Base is the latest full run; every re-check after it (`n8watch run --target … --only …`) is applied per device and check: a host that was re-checked and is fixed shows as fixed right away, the score follows. Tiles and table rows carry a ↻ marker with time and result of the re-check, and the comparison shows "Full run" vs. "Current". A click on a finding opens the side panel; *open large* or a double click opens the large window with the tabs Overview, Affected (the entries with their evidence), Fix and History (← → next finding, ↑ ↓ next entry, Esc back to the panel). Its address can be passed on |
| **Runs & trend** | 12 key figures with sparklines for 4 weeks / 8 weeks / 6 months / all (exposure, open findings, affected entries, fixed, newly affected, mean time to fix, coverage, devices, new devices, open again, accepted risks, runs without problems), exposure score per run and group, affected entries per run, fixed vs. new, biggest improvements / regressions / longest open, run table incl. re-checks |
| Report per run | `/report/<run>` – any imported run as the n8watch report |
| Finding list | All checks of a run with status filter and Δ, sortable by a click on a heading; the detail page shows devices with evidence, description, fix, trend and history |
| **Hosts** | Current state per host (incl. re-checks) as tiles or list (sortable by a click on a heading), grouped by network / OS / worst severity, filters (open, review only, clean, new, re-checked, not seen), side panel per host. The host page shows its findings as tiles like the report grid; a tile opens a panel with the tabs Finding (entry and evidence on this host, comparison), Other hosts, Fix, History and Mark |
| **Active checks** | Which checks run at all (see [below](#active-checks-and-scan-profiles)) |
| **Scan profiles** | Named selections of checks with targets and schedule |
| Fixes | Mitigation catalogue with planning status and the state of the linked findings |

The menu has five entries: *Current state*, *Results* (Findings, Hosts, Fixes), *Scans* (Run and schedule, Active checks,
Scan profiles), *History* (Runs & trend, Archive) and *Audit*. The groups fold out on mouseover, click, touch and keyboard.

### Active checks and scan profiles

**Active checks** (*Scans → Active checks*) is the one selection for the whole installation. Switch off what does not
exist in your network, for example the Exchange check without an Exchange server. Operator role, a reason is required,
every change goes to the audit log.

- A switched-off check **does not run anywhere** – not in the full scan, not in a re-check, not in a profile, not on the
  command line. Scan steps and queries that no active check needs are left out, so the scan gets shorter. Without any
  check that needs Active Directory, the audit account does not sign in at all.
- It counts no points, but it is **never shown as fixed**: score, report and finding list always say "55 of 63 checks
  active", who switched off what and why, and "Off, was open" for findings that were open before. The trend shows a
  dashed line where the selection changed, because values before and after are not directly comparable.
- Two checks are off by default because they need care (NWATCH-043, NWATCH-044); switching them on asks for a
  confirmation. Five checks could disturb the network or lock accounts and are only ever done by hand (NWATCH-010, 024,
  036, 037, 039).
- Templates (Everything, Active Directory, Without AD, Servers and web only) are starting points. After a full scan the
  page suggests changes, for example when no vCenter was found; nothing changes until you save.
- The worker writes the selection to `<output_dir>/checks.json` (root, 0600), where scheduled scans read it, too.
  `checks.disabled` in `scope.yaml` always wins and cannot be undone in the console.

**Scan profiles** (*Scans → Scan profiles*) are parts of the active checks, for example "AD hygiene" every weekday at
07:00. A profile has checks, targets (whole scope or hosts/networks) and a schedule (by hand, every day, Monday to
Friday, weekly); the scan steps follow from the checks. It updates only the findings of its own checks. A check that is
switched off under *Active checks* is greyed out here, is skipped in profiles that contain it and comes back by itself
when it is switched on again. Scheduled profiles are started by the worker, only inside `schedule.windows` and never two
scans at once; a start that was missed because the worker was not running is not caught up.

On the command line: `n8watch.py run --checks NWATCH-011 NWATCH-013 [--target …] [--label "AD hygiene"]`.

### Own views

The bar above *Current state* holds your views. **Everything** is the complete page and always there; **+ New view** makes a
part of it: checks by topic, by scan profile or one by one, severity, networks, and which blocks are shown in which order.
Everyone can save private views; views for everyone need the analyst role. One view can open first, per person.

- A view only filters and arranges. **The score is the one of the whole network in every view**, and a line on top says
  "This view shows 6 of 20 open findings" with the way back to everything.
- With a network filter, a finding that is open only in other networks shows as **Open elsewhere**, not as "No finding".
- Reports, archive and command line are not affected. Scans are not either: what runs is decided by the active checks.

### Report by e-mail

Every scan profile and the full scan can have a regular report (*Scans → Scan profiles*, operator role): every day, Mon to
Fri, weekly, every 2 weeks or monthly (first chosen weekday), with time, recipients, content and preview. A test e-mail can go
to a single address, so you see it before the team does. It covers only the checks and targets of the profile and shows the state
after its last finished scan; if none ran for 7 days, the report says so on top.

- The e-mail holds numbers and a link, **no host names**. The full report as an attachment is a switch per profile.
- The worker sends through Microsoft 365 (app registration with a certificate) or any mail server by SMTP, always encrypted with
  a checked certificate and only to `allowed_domains`, which an administrator sets
  on the scanner; the console cannot change them. Without this setup nothing is sent
  (see [docs/INSTALL.md](docs/INSTALL.md#mail-setup)).
- New and fixed findings are counted since the last report that was sent, so nothing between two reports is lost. If no scan
  has finished since then, the report says "not known" instead of 0.
- A running scan of the profile is waited for until 22:00. After an error there are three more attempts; a report whose day has
  passed is not sent later. Every sending is in the audit log, every report in the archive.

### Marks (reviewed / accepted risk)

On a host page (tab **Mark** of a finding) or a finding page you can mark
- this finding on this host, this finding on all hosts, or all findings of a host,
- as **Reviewed** (false positive / not exploitable – the entry counts 0 points) or **Accepted risk** (still counted, shown as accepted, needs an expiry of at most `max_accept_days`, default 365).

Entries without a device (accounts, files in SYSVOL) are marked on the finding page: *Choose entries*. The mark of a script
line follows the file and the masked line; if the command changes, the entry shows up again. A new password alone is not visible.

A reason is required. When an acceptance expires, the entry counts as open again and shows up under *Audit › Needs attention*. Marks can be revoked; a new mark for the same scope replaces the old one. Marks are stored next to the runs and survive every import.

With sign-in (`auth: signin`) the acting user is the signed-in account; in local mode (`auth: local`, SSH tunnel) it is `user:` from `config/web.yaml`, otherwise the Linux user running `serve`.

**Audit log:** every change goes into the database (page *Audit*) and as one JSON line into `audit_log` (default `~/.local/share/n8watch-web/audit.jsonl`, 0600) – a file your SIEM agent can read in as JSON. Optionally every entry also goes out as syslog to the SIEM (`siem:` in `web.yaml`, see [docs/INSTALL.md](docs/INSTALL.md)).

**Protection of the write path:** POST only, a per-session token (double-submit cookie, SameSite=Strict) and an Origin check; redirects only to local paths; input is validated (known finding and device, reason length, date range).

### Scans on demand

Tab **Scans**: hosts (IP, network or host name) plus the n8watch steps to run, or the whole scope as a normal full run. Every host page, finding page and the host panel has a **↻ Re-check** button that prefills targets and the steps needed for the open findings (e.g. SMB signing → `tcp, smb`; domain-wide checks → the domain controllers with `ldap`/`certipy`).

- The web app only queues a job. The **worker** (root) re-checks the target against the n8watch scope, runs `n8watch.py run --target … --only … --force`, shows the output live, imports the result and logs start/end in the audit log. One job at a time, a timeout per job, cancel stops the process group.
- Not offered on demand: `listen` (15 minutes of passive listening) and `udp`. Settings: `scan_steps`, `scan_max_addresses`, `scan_any_time`, `allow_full_scan`, `scan_timeout_min` in `config/web.yaml`; the worker applies them too and always takes the stricter value of its own and the console's.
- The worker also imports every new run automatically (including the scheduled ones) – no manual `import` needed any more.
- **Scan profile** as the target starts one of your [scan profiles](#active-checks-and-scan-profiles).
- *Last scans* lists every run with what it changed in the current state (fixed / still open / unreachable).

**Worker setup.** The worker runs as root, so it only starts from protected paths (root-owned, not writable by others, including every parent folder): n8watch in `/opt/n8watch` (its `install.sh` offers that), the worker code in `/opt/n8watch-web`, its config in `/etc/n8watch-web/worker.yaml`. `sudo deploy/install-worker.sh <your-user>` sets this up and installs the systemd unit; start it with `sudo systemctl enable --now n8web-worker`. WSL needs systemd enabled (`/etc/wsl.conf`: `[boot] systemd=true`). By hand: `sudo python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/worker.yaml worker` (`-I` is required; `PYTHONPATH`, `PYTHONHOME`, `LD_PRELOAD` … are refused). For a quick lab test from your home folder: `sudo python3 -I ./n8web.py worker --allow-unprotected-paths` (refused under systemd). The web app itself keeps running from your folder as your user.

### How "Current state" merges re-checks

- Only checks the re-check really ran count; "not checked" changes nothing.
- Per-host checks: only devices that answered are updated. A target that did not answer keeps its old state – nothing is closed by an unreachable host.
- Domain-wide checks (krbtgt, NTLM, AD CS …) change only if the re-check evaluated them (AD step with the DC as a target).
- The next full run becomes the new base.

### Hosts that were not reached: last known state

A host that is switched off during a full run is **not fixed**. Its findings stay in the current state from the last state it was seen in (its last full run plus the re-checks after it), marked `◌ … not seen since <date>`, and keep counting in *Affected*, the points and the exposure score.

- A finding counts as fixed only when a run reached the host and the check found it clean (full run or re-check).
- **Δ** in *Findings* compares with the state right before the latest full run (also with the last known state), so switched-off hosts do not show up as fixed. The `◌ n` pill shows how many entries are carried.
- Not carried: domain-wide findings, findings the latest full run did not evaluate or now measures differently, and hosts known only by their IP when that IP answers again (it belongs to another device now).
- Hosts: *◌ Not seen*, *Not seen > 30 d* (`long_unseen_days`) – they still count.

### Removing devices

Any device can be removed in the console – on its host page (*Remove device*) or several at once in the host list
(list view, any filter: tick the hosts, *Remove selected*). Operator role, reason required; every change goes to the
audit log (`retire.create`, `retire.revoke`, `retire.lifted`).

- A removed device leaves the current state, the score and the host list (filter *Removed* shows it, *Undo removal*
  brings it back).
- Nothing is deleted: runs and old reports stay as they were – they are the evidence of what was found when.
- If a scan (full run or re-check) finds the device again after the removal – also the same day – it is back automatically.

### HTML archive

The worker writes one self-contained HTML file per full run and a weekly snapshot of the current state (default Monday from 06:00; `archive_weekday`, `archive_hour`, `archive: false` to switch off) to `<db folder>/archive/`. Files are written once, owner-only, and open without the console. *Runs & trend → HTML archive* lists them; `sudo ./n8web.py archive` writes what is missing right away. Raw run data is not deleted by n8watch-web.

**Installation:** step by step from a fresh VM to the console with sign-in (Entra ID and/or local accounts) – [docs/INSTALL.md](docs/INSTALL.md).

## Schedule

What runs when, and what each run is for – the default "office hours" schedule; all times are configurable.

<p align="center"><img src="docs/schedule.svg" alt="Weekly schedule: host discovery Mon–Fri 10:30, full scan Wed 10:00, weekly report Thu 07:00, HTML archive Mon 06:00, worker always on, re-checks on demand" width="100%"></p>

## Command line

On an installed server the wizard runs everything as services – the worker imports new runs and writes the HTML
archive by itself. For the occasional manual step, run the console's command line as the service user:

```bash
n8="sudo -u n8web python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml"
$n8 status                                   # database summary
$n8 backup /var/lib/n8web/n8web-backup.db    # consistent copy of the database (never overwrites)
$n8 user list                                # local accounts (see Sign-in below)
```

`sudo ./setup.sh` → *Status & checks* shows the state of all services. Running the console by hand without the
wizard (development, lab): [docs/INSTALL.md](docs/INSTALL.md#running-the-console-by-hand).

## Data and security

- The database (default `~/.local/share/n8watch-web/n8web.db`) holds hosts, IPs and findings. Its folder is `0700` and the file `0600`. It lives outside the repo on purpose; `.gitignore` also excludes `*.db` and `config/web.yaml`.
- The web app reads through a read-only connection (`mode=ro`); only marks and the audit log are written, through a separate connection. It never touches the n8watch runs folder. Schema changes are applied automatically on start – make a backup first (`./n8web.py backup …`).
- All output is escaped (Jinja2 autoescape). The CSP allows scripts only from the app itself (`script-src 'self'`, no inline scripts). Frames are blocked and pages are not cached.
- Backups use `VACUUM INTO`, which gives a consistent copy while the app is running.
- **Root parts** (worker, `sudo … import`, `sudo … archive`): they switch to the owner of the database folder for every file they write there (database, job logs, archive, status file); root is used only to read the n8watch runs/config and to start/stop n8watch. A symlink or swapped folder in your home can therefore never make root touch another file. Files in the database folder that belong to someone else stop the worker with a `chown` hint.
- **The worker refuses to start as root** if its code, n8watch, the Python interpreter, any import path or a configuration file can be changed by another user, if Python was not started with `-I`, or if `PYTHONPATH`/`PYTHONHOME`/`LD_PRELOAD` … are set. This check is part of n8watch-web itself and runs before any module of the n8watch folder is imported (the n8watch folder is only added to the import path afterwards, and appended, so it can never shadow a standard module). The self-test hook `n8watch_cmd` is refused as root. n8watch runs with `python -I`, a fixed environment and `N8WATCH_STRICT=1` (it checks its own paths again).
- `serve` never runs as root and answers only for `allowed_hosts` (default 127.0.0.1/localhost – also blocks DNS rebinding). Requests over `max_body_kb` (256) get 413. At most `max_queue` (10) active scan jobs and `max_jobs_per_hour` (20) requests per user.
- **WSL2:** Windows forwards `localhost` to WSL by default, so programs on the Windows host can reach the console too. In local mode there is no sign-in – run console and worker there only while you need them.
- `sudo python3 tests/security_test.py --n8watch core` checks the root rules (symlinks, protected paths, privilege split); `tools/release.sh` builds releases only through mandatory gates: clean tree, lockfile, secret patterns, gitleaks, pip-audit (console and core), self-test and security test (root) of the core and of the console, and a CycloneDX SBOM. Missing tools block a stable release; `--dev --skip …` is only for development builds and is recorded in `<zip>.gates.txt` and the file name.

## Testing without real data

```bash
python3 tools/make-demo.py --n8watch core --out ~/n8web-demo              # 6 demo runs from the n8watch self-test
python3 tests/selftest.py --n8watch core                                   # import + all pages, no root, no network
```

### Tests and CI

| Suite | What it checks | Root |
|---|---|---|
| `tests/selftest.py --n8watch core` | console end to end: import, all pages, sign-in, lockout, limits, scans | no |
| `tests/security_test.py --n8watch core` | root worker, privilege split, service account, install scripts | yes |
| `core/tests/selftest.py` | parsers and all checks against real tool output (fixtures) | no |
| `core/tests/security_test.py` | core hardening: paths, permissions, input handling, supply chain | yes |
| `tests/vm_systemd_test.py`, `core/tests/integration_test.py` | timers and real tools – on the scanner VM only | yes |

[GitHub Actions](.github/workflows/ci.yml) runs the four main suites on every push and pull request in a clean Debian/Python 3.13
container with the hash-pinned dependencies (`requirements.lock`, `core/requirements.lock`, `tests/requirements-test.lock`),
and checks that the lock files are fully pinned, that no secret patterns are in the code and – every Monday as well – that
`pip-audit` finds no known vulnerability in the pinned dependencies. `tools/release.sh` runs the same suites as mandatory gates
before every release.

## Sign-in: Microsoft Entra ID and/or local accounts

Without sign-in the console only listens on 127.0.0.1 and is reached through an SSH tunnel. With sign-in it is served
over HTTPS by Apache and shows a sign-in page with **"Sign in with Microsoft"** (Entra ID), **local accounts**
(password + authenticator app), or both:

```
browser ──HTTPS 443──> Apache (TLS; Entra session via mod_auth_openidc) ──> console (127.0.0.1:8088)
                                                                            sign-in page, local accounts,
                                                                            verifies the ID token, roles
```

```
sudo apt install apache2 python3-jwt libapache2-mod-auth-openidc   # the last one only for Entra ID
sudo deploy/install-sso.sh --host <fqdn> [--tenant <tenant id> --client <client id>] [--accounts] --user <web user>
```

Everything comes from the distribution, so `apt upgrade` keeps it current. Step by step: [docs/INSTALL.md](docs/INSTALL.md).

| Role | May |
|---|---|
| viewer | read everything, own private views |
| analyst | + marks (reviewed, accepted risk), views for everyone |
| operator | + on-demand scans, active checks and scan profiles, reports by e-mail, retiring devices |

**Entra ID.** App registration with redirect URIs `https://<host>/oauth2/callback` and `https://<host>/`, app roles
`n8watch.viewer|analyst|operator`, delegated `openid email profile`, *assignment required*. `install-sso.sh` asks once
for the client secret (root-only 0600; `--new-secret` after a rotation). The Microsoft sign-in starts only from the
button (`/oauth2/login`, which also requires an n8watch role); afterwards Apache passes the ID token as Bearer, and the
console verifies it itself (RS256 against Entra's keys, tenant, audience, expiry) and takes name and role from it. A
client-sent `Authorization` header never reaches the console. Entra endpoints are fixed in the config: outbound only
to `login.microsoftonline.com`. The session lasts as long as the ID token (about 1 h); the sign-in page then forwards
returning Microsoft users silently. A role that is withdrawn or changed in Entra therefore takes effect with the next
token, at the latest after about an hour; `sudo systemctl restart apache2` ends all Microsoft sessions at once.

**Local accounts.** Created only on the server, never in the web:

```
sudo -u <web user> python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml user add <name> --role operator
#   asks for the password (at least 14 characters), shows the QR code / key for the authenticator app, confirms a code
... user list | user role <name> --role viewer | user unlock <name> | user remove <name>
```

Two steps – user + password, then the 6-digit TOTP code; step 1 never tells whether the password was right. Password (scrypt) **and** code are always required; every code works once; 5 failures lock the account
for 15 minutes; sessions end after 8 hours or 1 hour idle; the session token is stored only as a hash. The audit log
shows `local:<name>`. Install `qrencode` to get the QR code in the terminal.

Scope, credentials and the allowlist are not editable in the web at all – they stay in `/etc/n8watch` on the scanner.

## Layout

```
setup.sh                        guided setup: install, update, accounts, sign-in, options, status
uninstall.sh                    guided removal (archive first, secrets shredded)
core/                           the hardened n8watch core (scanner, checks, report, its tests and installer)
n8web.py                        CLI: import · serve · worker · status · backup · user (local accounts)
n8web/config.py                 settings, link to the n8watch checkout
n8web/db.py                     SQLite schema (migrations), connection, backup
n8web/importer.py               result.json -> runs, run_hosts, findings, affected, devices
n8web/state.py                  current state: latest full run + re-checks + last known state of hosts not reached
n8web/trend.py                  key figures and charts for Runs & trend
n8web/hosts.py                  host view of the current state (findings per device, identity conflicts)
n8web/marks.py                  marks (reviewed / accepted), effect on the score, audit log, SIEM forwarding
n8web/checksel.py               active checks, templates, suggestions, scan profiles and their schedule
n8web/views.py                 own views of the current state: selection, private or shared, start view
n8web/reports.py               reports by e-mail: mail settings, schedule, sending (worker only)
n8web/jobs.py                   scan jobs: validation, queue, worker (systemd scope per job, import, archive)
n8web/retired.py                removed devices: leave the current state, back when a scan finds them again
n8web/auth.py                   who is acting: no sign-in (tunnel), or Entra ID token check + roles
n8web/accounts.py               local accounts: scrypt password + TOTP, limits, lockout, sessions
n8web/privs.py                  privilege split for the root parts (files as the database owner)
n8web/web.py                    FastAPI routes; writes (marks, scans, removing) need the matching role
n8web/templates/, static/       Jinja2 pages, CSS (n8watch palette), small scripts
deploy/                         install-core-worker.sh (core + worker), worker unit, install-worker.sh, migrate-service-account.sh
deploy/install-sso.sh           HTTPS + sign-in: Apache (TLS), Entra ID (mod_auth_openidc) and/or local accounts
docs/INSTALL.md                 installation guide · docs/HARDENING.md security measures · docs/screenshots/
tools/release.sh                release with mandatory gates · tools/merge-locks.py SBOM input · tools/make-demo.py demo runs · tools/make-favicon.py favicon
tests/selftest.py               end-to-end test (runs tests/checks_test.py: active checks, profiles; tests/views_reports_test.py: views, reports) · tests/security_test.py security rules · tests/vm_systemd_test.py on the scanner
.github/workflows/ci.yml        CI: test suites, lock-file, secret and pip-audit checks · tests/requirements-test.lock test-only deps
```

## Acknowledgments

n8watch is mostly glue. The real work is done by these projects – thank you to everyone who builds and maintains them:

**Scanner (n8watch core)**

| Project | Used for |
|---|---|
| [Nmap](https://nmap.org/) | host discovery, port and service scans, NSE scripts (SMB, RDP, SSH, TLS certificates …) |
| [NetExec](https://github.com/Pennyw0rth/NetExec) | SMB, LDAP and MSSQL checks with the audit account |
| [Certipy](https://github.com/ly4k/Certipy) | AD CS enumeration (ESC1, ESC6, ESC8, ESC16) |
| [Impacket](https://github.com/fortra/impacket) | SMB session enumeration over RPC |
| [RelayInformer](https://github.com/zyn3rgy/RelayInformer) | MSSQL Extended Protection (EPA) check |
| [onesixtyone](https://github.com/trailofbits/onesixtyone) | SNMP community check |
| [PyYAML](https://pyyaml.org/) | configuration and finding catalogue |
| [Responder](https://github.com/lgandx/Responder) | inspiration for the passive NBT-NS/LLMNR/mDNS listener (analyze mode) |
| [Kali Linux](https://www.kali.org/) | the platform it all runs on |

**Web console (n8watch-web)**

| Project | Used for |
|---|---|
| [FastAPI](https://fastapi.tiangolo.com/) and [Starlette](https://www.starlette.io/) | the web application, request handling and middleware |
| [Uvicorn](https://www.uvicorn.org/) | the web server behind Apache |
| [Jinja](https://jinja.palletsprojects.com/) | page templates (with autoescaping) |
| [SQLite](https://sqlite.org/) | the database of runs, marks and the audit log |
| [PyJWT](https://pyjwt.readthedocs.io/) | verifying the Entra ID tokens |
| [Apache HTTP Server](https://httpd.apache.org/) | TLS in front of the console |
| [mod_auth_openidc](https://github.com/OpenIDC/mod_auth_openidc) | "Sign in with Microsoft" (OpenID Connect) |
| [qrencode](https://fukuchi.org/works/qrencode/) | QR codes for the authenticator app in the terminal |

The AD CS checks build on the research by Will Schroeder and Lee Christensen ([Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/)) and everyone who added to it since.

Thanks to the penetration testers whose work inspired the finding catalogue.

The banner uses the figlet fonts *ANSI Shadow* and *Calvin S* and is rendered with DejaVu Sans Mono.

n8watch itself was written together with [Claude](https://claude.ai/) by Anthropic – from the first scan step to the report, the web console, the setup wizard, the self-tests and this README.

All of these projects have their own licenses; n8watch does not bundle any of them.

## License

Copyright (C) 2026 n8watch contributors

n8watch-web – console, worker and the scanner in `core/` – is licensed under the **GNU Affero General Public License v3.0** (AGPL-3.0-only) – see [LICENSE](LICENSE).

In short:

- **Allowed:** use it anywhere – at home, in your company, as a consultant –, read and change the code, share it,
  also commercially.
- **Condition:** if you share n8watch or a changed version, or let others use a changed version over the network
  (e.g. a hosted console), you must make its complete source code available to them under the same license.

No warranty. The third-party tools n8watch runs (nmap, NetExec, certipy, RelayInformer …) keep their own licenses and
are not part of n8watch.
