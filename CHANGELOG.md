# Changelog

All notable changes to n8watch-web (console, worker and scanner core) are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.1] – 2026-12-30

### Fixed

- NWATCH-002 no longer lists hosts as affected because NetExec printed `SMBv1:None`. NetExec 1.5 prints this instead of `False`
  when its SMBv1 connection failed. The answer of nmap (`smb-protocols`) from the same scan now decides, for hosts without one
  nmap asks again, only negotiating and without a logon.
- NWATCH-001 could miss hosts that do not require SMB signing: NetExec 1.5 can print `signing:True` for every host with SMB 3.1.1,
  depending on the version of Impacket. Here nmap (`smb2-security-mode`) decides as well. More hosts can show up after the
  update; they were open before, too.
- The answers of nmap about SMB signing and SMB versions were not found in its output, so both checks had no result without NetExec.
- Entries without a usable answer, in every check, are called *not verified* instead of *affected* on the page of a finding, in the
  side panel and in the large window, with a note that this is neither a hit nor an all-clear. When a later scan reaches the
  device, an older missing result does not count as its last known state.
- When the result of a run changed and was imported twice within one second, *Current state* and the pages of the findings kept
  showing the first version until the next import. The last known state of a device could stay outdated in the same way.

## [1.2.0] – 2026-12-30

### Added

- Reports by e-mail can be sent every day, Mon to Fri, weekly, every 2 weeks or monthly. Existing reports stay weekly. The page
  shows when the next one is due.
- A test e-mail can go to a single address instead of all recipients, and shows exactly what is entered in the form. The
  button is always visible and says what is missing.
- **Eight more Active Directory checks** – 62 checks in total, 17 of them Active Directory. They only read, with the normal
  audit account:
  - NWATCH-055: passwords in Group Policy Preferences (`cpassword`) in SYSVOL.
  - NWATCH-056: possible passwords in logon scripts and configuration files in SYSVOL/NETLOGON, always as *review*.
  - NWATCH-057: accounts without Kerberos pre-authentication (AS-REP roasting); no ticket is requested.
  - NWATCH-058: accounts with "password not required", reversible encryption or DES only.
  - NWATCH-059: possible passwords in the description, notes or comment of users and computers, as *review*.
  - NWATCH-060: Windows computers without LAPS. Hybrid joined computers are *review*, because the password can be in Entra ID.
  - NWATCH-061: Tier-0 admin accounts without a logon for 90 days or with a password older than a year.
  - NWATCH-062: domain password policy with short passwords, no lockout or reversible encryption.
- Passwords that NWATCH-055, 056 and 059 find are masked in memory and appear in no file, database, log, report or e-mail.
- In front of a password found by NWATCH-056 only the command, names of options, paths and the account stay readable. Any other
  value on the line, such as an API key or a URL with credentials, is masked too.
- A file in SYSVOL that is locked, not readable or larger than 2 MB is listed as *review* and never closes what was found in it
  before (NWATCH-055, 056).
- An LDAP query that the domain controller refuses counts as an error of the check, no longer as an empty result. This also
  applies to the older Active Directory checks.
- Single entries without a device (accounts, files) can be marked as reviewed or accepted, not only the whole finding.
- Trend and report say from which run on new checks count, because they can raise the score.
- New settings in `scope.yaml` under `ad:` – `admin_inactive_days`, `admin_password_max_age_days`, `min_password_length`.
- A test proves that a scan never writes to Active Directory or SYSVOL and keeps no password it finds.
- NWATCH-063: no account lockout after wrong passwords. This was part of NWATCH-062, which now covers only the password rules
  (length and reversible encryption). That makes 63 checks in total, 18 of them Active Directory.
- The host inventory of the *Current state* has the filters of the *Hosts* page with the same numbers: open, critical, review,
  clean, new, re-checked, not seen, removed. It shows the findings of each host, also as tiles, and links to the host page.
- The filter bar over the checks of the *Current state* and of every report looks and works like the one of the *Hosts* page: search
  in front, new filters *Critical*, *New* and *Re-checked*, and a switch between list and tiles that the browser remembers.
- **Evidence** below every affected entry on the page of a finding: what the tool or the directory answered (at most 20 lines, the
  decisive part highlighted), with command and time, and mostly a command to check it yourself. It comes from the run that found
  the entry. Passwords and own SNMP community names stay masked, findings about passwords have no command, and reports and
  e-mails do not contain evidence. Runs of older versions show it as far as their data goes, without command and time.
- **Large window** for a finding in the *Current state*, in addition to the side panel: *open large* in the panel or a double click
  on the finding. It has the tabs Finding, Devices, Evidence, Fix and History; the evidence has the full width, with a searchable
  list of the entries next to it. ← → goes to the next finding, ↑ ↓ to the next entry, Esc or a click beside the window leads back
  to the side panel. Every finding has its own address to pass on. In an own view the window shows the networks of that view.
- The footer of the console shows the build next to the version, for example `n8watch 1.2.0 · build 0a1b2c3`. It is the commit id
  in the first line of `n8watch-web.zip.gates.txt`. `tools/release.sh` writes it into the archive; a git clone shows only the version.
- The tables under *Results* → *Findings* and *Hosts* can be sorted by a click on a heading. A second click turns the order round, a
  third one brings back the usual order. Severity, status, IP addresses and dates are sorted by their meaning, empty cells stay at
  the end. It works together with search and filters, and the order stays when a filter loads the page again.
- The update instructions in `README.md` and `docs/INSTALL.md` show the download from GitHub and recommend a VM snapshot first,
  because a rollback restores only the program folders and not the database.

### Changed

- The page of a finding is shorter: one line per re-check with the numbers, the names only on a click. Accounts, computers and
  files have their name in the first column, what all entries have in common is said once, and long tables start with 20 rows.
- LDAP connections of n8watch refuse every write operation themselves.
- *Re-check* of a finding from Active Directory runs at the domain controller, also when no device is listed.
- New and fixed findings in a report are counted since the last report that was sent, with its date, instead of always 7 days.
- E-mail and report look like the console: logo, tiles, open findings by severity. The e-mail has light colours that mail
  programs turn dark by themselves; the report is dark on screen and light on paper. The logo is part of the e-mail,
  nothing is loaded when it is opened.
- *Delete profile* stands at the top of a scan profile and says that its schedule and report end as well.
- The large window has four tabs instead of five: Overview, Affected, Fix and History. *Overview* shows what the finding is, risk
  and fix side by side, the number of affected entries over time and the affected entries at the right. *Affected* replaces Devices
  and Evidence: one line per entry with name and address, a reason that all entries share once above the list, the evidence next to it.
- The tab *Fix* of the large window shows what to do at the left – what to check before, numbered steps, the command to verify – and
  at the right the affected entries, the findings the fix covers, the progress and the planning.

### Fixed

- In the console the side panel of a finding shows again which device, account or file an entry belongs to. The style of the
  menu had hidden the names since 1.1.0; reports by e-mail and in the archive files were not affected.
- Pages of the console that load at the same moment no longer disturb each other. They shared one database connection, which could
  end in "Internal Server Error", "run not found" or incomplete data.
- Entries such as "DC01.example.local (reason)" show name and reason apart, on the page of a finding and in the large window.

## [1.1.0] – 2026-12-29

### Added

- The version is shown in the header of the setup wizard and, after signing in, in the footer of the web console.
  The sign-in page does not show it. It comes from the new file `VERSION`.
- **Active checks**: choose in the console which checks run at all, to fit the tool to your own network. Operator role
  with a reason, templates, suggestions from the last full scan and a preview of the scan steps. Switched-off checks do
  not run anywhere and count no points; score, report, findings and trend say so and never show them as fixed.
- **Scan profiles**: your own selection of checks with targets and a schedule. The scan steps follow from the checks, and
  a profile updates only its own findings. New command line options `run --checks … --label …`.
- The trend marks runs before which the selection of the checks changed.
- Findings can be filtered by scan profile.
- **Own views of the current state**: choose checks (by topic, by scan profile or one by one), severity, networks and which
  blocks are shown, private or for everyone. The score is always the one of the whole network, and every view says how
  many open findings are outside it. A finding that is open only in other networks shows as "Open elsewhere", never as
  "No finding". Reports and the weekly archive stay complete.
- **Weekly report by e-mail** per scan profile and for the full scan: day, time, recipients and content, with preview and
  test e-mail. The e-mail holds only numbers and a link; the full report as an attachment can be switched on per profile.
  Every report is kept in the archive.
- E-mail needs a mail server set up on the scanner (`sudo ./setup.sh`, Optional setup). Always encrypted with a checked
  certificate, recipients only in allowed domains, every sending in the audit log. Without it nothing is sent.
- **E-mail through Microsoft 365** as a second way besides SMTP, to choose in *mail setup*: app registration with a certificate
  instead of a password, port 443 only. The setup creates the certificate, prints the steps and commands to limit the app to
  one mailbox, and tests that it cannot send as another one. An app that could send as every mailbox is refused. The console
  warns before the certificate ends.
- `n8web.py mail --to …` tests the mail setup from the command line.

### Changed

- The menu is grouped: *Current state*, *Results*, *Scans*, *History* and *Audit*. The groups fold out on mouseover,
  click, touch and keyboard. All pages keep their addresses.
- A job from the console now waits while another scan is running, instead of failing.
- The setup wizard calls the entry for the mail server *mail setup* (`sudo ./setup.sh`, Optional setup).

### Security

- Sending a weekly report has a time limit for the whole conversation with the mail server, and during a scan only one
  e-mail is sent per round, so a slow mail server cannot delay stopping a scan. The worker sends at most 100 e-mails in
  24 hours.
- A slow SIEM receiver no longer holds up the console, the worker or a scan: events are queued without waiting, and every
  transfer has a time limit.
- Text found during a scan can no longer disturb the data block of the HTML report.
- Odd numbers in addresses and forms are answered with "not found" instead of an internal error.
- `tools/release.sh` stops when the archive could not be written completely.
- Sign-in: guesses from elsewhere no longer keep out a client that signed in with this name before, IPv6 clients count per
  network, the code step has its own limit, and refused attempts are one audit entry per client instead of one each. A new
  sign-in ends the session the browser had before, and sign-out, removal and role changes also count for a form that is
  still being sent. Every Microsoft sign-in is recorded once, whichever page comes first.
- Console: messages after an action are only shown when the console wrote them, error pages before the sign-in show neither
  version nor last import, and the audit page shows names of private views only to their owner and reasons of failed
  sign-ins only to operators. Changes of views and marks are limited per person and hour.
- Scanner: answers of devices, broadcasts and AD attributes can no longer stop a step, slow down the evaluation, control
  the terminal or be taken for the address of another host. One unreadable host in the nmap output no longer costs the
  others, and the gap is reported. Own SNMP community names are hidden in findings and reports.
- The password check on the command line follows the same rules for LDAP as the scan: only verified, or explicitly allowed.
- Worker and setup never follow links in the web user's folders, refuse a database folder that belongs to root, and only
  the worker's main loop delivers events to the SIEM. A long backlog is sent in parts.

### Fixed

- `scan_any_time: false` in `web.yaml` now also counts for the worker.
- Renewing the certificate or changing the sign-in keeps scan limits and other settings in `web.yaml`; the previous file is
  kept as a backup.
- A weekly report that is already queued no longer goes to recipients removed meanwhile, or when it was switched off.
- A damaged job no longer ends the worker, and a job waits until the latest selection of the checks is in place.
- The uninstaller stops the services before the running scan jobs and also shreds the key of the mail setup.
- With MSSQL EPA, an unusable answer of one server no longer ends the check for the others.
- The console's content policy allows the redirect to Microsoft when signing out; browsers that check it blocked this step.

## [1.0.0] – 2026-12-28

First stable release. Console, root worker and the hardened scanner core (`core/`) are tested and released together.

### Scanner core

- 51 read-only checks in four groups: relay / man-in-the-middle (18), cleartext and legacy protocols (12),
  attack surface (12) and Active Directory (9). No exploits, no brute force, no coercion, no traffic capture,
  no ARP spoofing.
- AD CS checks for ESC1, ESC6/ESC16 and ESC8 (certipy, on by default and can be switched off).
- MSSQL Extended Protection (EPA) check, on by default and can be switched off.
- NWATCH-050: Tier-0 accounts (RIDs 512, 518, 519, 544, resolved recursively) that are not in *Protected Users*;
  disabled accounts and stale `adminCount` do not count.
- NWATCH-051: domain controllers that accept NTLMv1, checked passively from the GPO chain of the domain
  controllers' OU and `GptTmpl.inf` in SYSVOL (`LmCompatibilityLevel`); not set counts as open (default 3),
  Windows Server 2025 counts as not affected.
- Device identity: SMB name and domain, then the certificate (IP in the SAN), the IP address only as a fallback.
- A finding is closed only by a successful check; devices that were switched off do not count as fixed.
- Exposure score per group: base points (critical 40 / high 20 / medium 10 / low 5) × spread
  (1 · up to 5 devices 1.25 · up to 20 1.5 · more than 20 2), capped at 100 per group; the overall score is the
  highest group score.
- Self-contained HTML report and `result.json` per run, compared with the previous runs.

### Known exploited versions

Three more checks in the group attack surface – 54 checks in total, 15 of them attack surface.

- NWATCH-052: Exchange servers with a build that is affected by CVE-2026-42897.
- NWATCH-053: vCenter with a build that is affected by CVE-2026-59310, CVE-2026-123890 or CVE-2026-123903.
- NWATCH-054: IIS with ASP.NET and CVE-2026-142748 ("NemesIIS"). Sites are asked by address and by the
  host names known from DNS, certificates and NTLM. Open if an error page shows an affected build or the file date of
  `System.Web.dll` is older than the fix, review if ASP.NET runs but shows neither.
- All three only read versions without a logon (new part of the `tcp` step) – no exploit test. An affected version is not
  always exploitable.

### Web console

- FastAPI + SQLite console with the pages *Current state*, *Trend*, *Findings*, *Hosts*, *Scans*, *Fixes*,
  *Archive* and *Audit*.
- Marks: *reviewed* (counts 0 points) or *accepted risk* (still counted, expires after at most 365 days by
  default), always with a reason and written to the audit log.
- *Fixes*: mitigation catalogue with planning status and the state of the linked findings.
- Scans on demand (single hosts or the whole scope) and automatic import of scheduled runs.
- Last known state for devices that were not reached; removing devices, also several at once.
- Audit trail in the database and as JSON lines, optionally forwarded as syslog to a SIEM.
- Link to the source code in the footer of every page (AGPL-3.0).

### Sign-in and roles

- Microsoft Entra ID (Apache with `mod_auth_openidc`) with app roles viewer / analyst / operator, and/or
  local accounts with password and authenticator app (TOTP).
- Local accounts: a wrong code after the right password locks the account; wrong passwords are only slowed down,
  also per client.

### Installation and operation

- `setup.sh` wizard: production server, quick test, SSH tunnel only or scanner only; update to a release and
  roll back to a backup; status and checks. `uninstall.sh` archives the data first.
- The console runs as the service user `n8web` (no sudo, no login shell) and never as root.
- The root worker starts only from protected, root-owned paths, takes the stricter limits of `worker.yaml` and
  `web.yaml`, and refuses a job if `web.yaml` cannot be read.

### Security and supply chain

- Every Python dependency pinned with hashes (console, core and tests).
- Release gates in `tools/release.sh`: clean tree, lock files, secret patterns, gitleaks, pip-audit, self-tests,
  security tests (root) and a CycloneDX SBOM; a stable release cannot be built if a gate is missing or fails.
- GitHub Actions runs the four test suites in a clean Debian / Python 3.13 container plus lock-file, secret and
  pip-audit checks on every push and pull request, and every Monday again.
- Private vulnerability reporting, see [SECURITY.md](SECURITY.md).

### Fixed

- Scheduled runs: the discovery, full scan and report services shared one systemd `RuntimeDirectory`. When one of them
  ended (for example a discovery that found a scan already running), systemd removed the folder with the working files
  of the active scan, which then stopped at the SMB step. Every service now has its own folder below `/run/n8watch`.
- `setup.sh` → *Update* now also rewrites the installed scan services (`n8watch.py install-schedule --refresh`); timers
  and the schedule stay as they are.
- Scans page: a running scheduled scan shows its start time instead of "running since ?".
- Report: a web page with a blank title no longer stops the report; the explanation of an entry is optional everywhere.
- Console: the sign-in check uses the path the router uses, and every page checks the signed-in user a second time.
- Findings on client isolation, LDAP signing and channel binding, end-of-life systems and session enumeration are closed
  only for hosts the check really covered. End-of-life computers from AD stay when a run has no AD data. The history
  shows runs that did not cover a device as "not checked" instead of "not affected".
- MSSQL check: at most 16 instances per host from the host's own answer, invalid ports are ignored, and the step has a
  time budget (`mssql_epa.budget_minutes`, default 60). Instances that were not tested are listed.
- Documentation: the MSSQL EPA check logs on to every SQL instance in the scan scope, not only to the allowlist
  (`mssql_epa.only_allowlist: true` restricts it).

[Unreleased]: https://github.com/1sLpN/n8watch-web/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/1sLpN/n8watch-web/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/1sLpN/n8watch-web/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/1sLpN/n8watch-web/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/1sLpN/n8watch-web/releases/tag/v1.0.0
