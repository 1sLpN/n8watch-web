# Changelog

All notable changes to n8watch-web (console, worker and scanner core) are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Reports by e-mail can be sent every day, Mon to Fri, weekly, every 2 weeks or monthly. Existing reports stay weekly. The page
  shows when the next one is due.
- A test e-mail can go to a single address instead of all recipients, and shows exactly what is entered in the form. The
  button is always visible and says what is missing.

### Changed

- New and fixed findings in a report are counted since the last report that was sent, with its date, instead of always 7 days.
- *Delete profile* stands at the top of a scan profile and says that its schedule and report end as well.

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

[Unreleased]: https://github.com/1sLpN/n8watch-web/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/1sLpN/n8watch-web/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/1sLpN/n8watch-web/releases/tag/v1.0.0
