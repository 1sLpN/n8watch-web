# Hardening – n8watch-web

What protects the console, the root worker and the scanner host – and which test proves each measure. The scanner
core has its own list: [core/docs/HARDENING.md](../core/docs/HARDENING.md). Reporting a vulnerability: see
[SECURITY.md](../SECURITY.md).

Evidence: `tests/selftest.py` and `tests/security_test.py` (offline, part of every release gate); on the scanner
`tests/vm_systemd_test.py` (systemd job isolation, also inside the worker's limits). Test names below are the labels
these scripts print.

| Area | Measure | Test |
|---|---|---|
| Sign-in | Apache with mod_auth_openidc in front: Microsoft Entra ID (fixed endpoints, RS256, tenant, audience, expiry; role from the token) and/or local accounts. Forged identity headers never reach the console | `SSO:` tests |
| Local accounts | Created only on the server (CLI). scrypt passwords, authenticator app (TOTP) mandatory, two steps – step 1 never reveals whether the password was right; lockout after 5 failures | `accounts:` tests |
| Sign-in limits | Per name, per client and overall before the password check – the same for known and unknown names; capped open sign-in steps; password check outside the file lock | `AUD-006` |
| Account changes | Reset, role change or removal invalidates sign-in steps already started | `AUD-009` |
| Identity | Entra users are identified by tenant + object ID; the UPN is shown only | `AUD-010` |
| Sessions, CSRF | `__Host-` cookies, Secure, SameSite=Strict; CSRF token bound to the session (also per Entra sign-in), rotated at sign-in and sign-out; signed-out Entra sessions are refused until their token expires | `AUD-011` |
| Input | Codes: six ASCII digits only; request size limit (413); TrustedHost (`allowed_hosts`); Jinja2 autoescape; CSP `script-src 'self'`, no frames, no caching | `AUD-012`, security tests |
| Roles | viewer / analyst (marks) / operator (scans, removing devices); write controls hidden and refused server-side | `viewer`, `operator` tests |
| Root worker | Own trust check of code, interpreter, import paths and configuration before anything else is imported; started with `python3 -I`; files in the database folder written with the owner's rights only | security tests (SEC-001/002) |
| Scan jobs | Every job in its own systemd scope (cgroup); cancel or timeout stops every process it started; "cancelled" only after the end is confirmed; runtime secrets removed afterwards | `AUD-003`, `vm_systemd_test.py` |
| Scan scope | Credentialed access fixed to the job's targets before the first logon; the DC outside the targets gets one logon check, logged as an infrastructure exception | `AUD-007` (core) |
| Results | Findings close only after a successful, complete check (per service and instance); positive results always count; same device name on several addresses = identity conflict | `AUD-001`, `AUD-002` |
| Audit trail | Every mark, scan, sign-in and removal in the database and as JSON lines; optionally as syslog to the SIEM (TCP, or TLS with certificate check), queued while unreachable, NOT_VERIFIED until the first transfer | `AUD-008` |
| Weekly reports | Only the root worker sends; mail settings and allowed recipient domains live in `worker.yaml`, not in the console. TLS 1.2+ with a checked certificate, no unencrypted mode; password file root-only 0600; every address checked again before sending; no host names in the e-mail unless the attachment is switched on; at most 10 test e-mails per hour | `views_reports_test.py` |
| Services | Worker: bounded capability set, system-call filter, no namespaces, private devices. Console: no capabilities, no privileged system calls, W^X, own processes only. Apache: unneeded modules disabled | `AP-06` checks |
| Service account | The console runs as a service account without sudo or login shell (`deploy/migrate-service-account.sh`); the installer warns otherwise | `AP-06 service account` |
| Releases | Only through gates: clean tree, lockfiles with hashes, secret patterns, gitleaks, pip-audit, all test suites, name filter, CycloneDX SBOM of console and core | `tools/release.sh` |

## Known limits and defaults

- Device identity follows the self-reported SMB name and domain, also across address changes. A device that reports a
  foreign name is taken for that device; simultaneous duplicates are shown as identity conflicts.
- Sign-in limits live in the console process; a restart resets them. Account lockout after failed codes is stored.
- Syslog with `transport: tcp` is unencrypted; use `transport: tls` where the receiver (or a relay in front of it) accepts TLS.
- A weekly report sent as an attachment names devices and their findings and is no longer under the console's control.
  Leave the attachment off unless the mailbox is protected accordingly.
- The worker runs as root (raw sockets for nmap, root-owned scanner data) with a bounded capability set.
- Local mode (`auth: local`) has no sign-in – loopback / SSH tunnel only.
