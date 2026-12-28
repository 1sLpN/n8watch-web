# Changelog

All notable changes to n8watch-web (console, worker and scanner core) are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/1sLpN/n8watch-web/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/1sLpN/n8watch-web/releases/tag/v1.0.0
