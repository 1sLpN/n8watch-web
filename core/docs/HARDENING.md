# Hardening – n8watch core

What protects the scanner, its credentials and the machine it runs on – and which test proves each measure.
Reporting a vulnerability: see [SECURITY.md](../SECURITY.md).

Two kinds of evidence:
- `tests/security_test.py` – offline, no network, run as root. Every release carries its results
  (`*.security-results.json`: tester, host, commit, status per test).
- `tests/integration_test.py` – on a real scanner with the real tools and domain (IT-001 … IT-020). Only these
  results show production behaviour; tests whose preconditions are missing report NOT RUN (exit 2).

| Area | ID | Measure | Offline test | Integration test |
|---|---|---|---|---|
| Secrets | SEC-016 certipy | Password on stdin (getpass prompt without terminal), never in argv. On by default; the unverified LDAP transport is recorded in the result and `ad.unverified_ldap_tools: []` switches it off (operator decision, see below) | `SEC-016/017` (fake tools read `/proc/<pid>/cmdline`) | IT-007 |
| Secrets | SEC-017 RelayInformer | Password on stdin; verified with the real tool (getpass fallback reached, nothing in argv/output) | `SEC-016/017` | IT-008 |
| Secrets | SEC-026 | Password files, NetExec work folder, rpcclient auth file only in `/run/n8watch/run-*` (tmpfs, 0700, root, no symlink); removed at the end, on error, Ctrl+C, SIGTERM (atexit + signal handler), by systemd (`RuntimeDirectory=n8watch/<unit>`, one per timer unit) after a crash; leftovers purged at the next start | `SEC-026`, SIGTERM test | IT-017 |
| Secrets | SEC-039 | One redaction list for terminal, run.log, raw output, result.json, report; final sweep over every file of the run | `SEC-039` | IT-018 |
| LDAP | SEC-019 | ldap3 is the default; LDAPS/StartTLS with CA **and** DC name (`ad.dc_name`) | matrix: valid ✓, foreign CA ✗, expired ✗, wrong name ✗ (nothing sent), unreachable → no fallback, no CA → refused | IT-009/IT-010 |
| LDAP | – | NTLM bind carries the LDAP channel binding token (RFC 5929 tls-server-end-point of the verified DC certificate) – works with DCs that enforce channel binding (80090346) | token value, AV pair, token inside the NTLMv2 response | IT-009 |
| LDAP | SEC-020 | Unprotected LDAP refused (only `ad.ldap_insecure`, flagged); NetExec LDAP only via `ad.unverified_ldap_tools` (flagged in the result); certipy on by default, switchable | `certipy on by default, off with …` | IT-007 |
| Code, files, unit | SEC-014 | Trust check of code tree, interpreter, config, import paths; strict start (`N8WATCH_STRICT=1`, `-I`) | ST-001, env tests | IT-001/IT-002 |
| Code, files, unit | SEC-024 | Every write: atomic, owner-only, O_EXCL/O_NOFOLLOW (`write_private`); output folder trust-checked before anything is created (run, report, compare) | ST-002 | IT-003 |
| Code, files, unit | SEC-025 | Unit: ProtectSystem=strict, ReadWritePaths=output, RuntimeDirectory/LogsDirectory, capability set NET_RAW/NET_ADMIN/NET_BIND_SERVICE, ProtectHome, PrivateDevices, RestrictAddressFamilies, SystemCallFilter=@system-service; `systemd-analyze verify` clean, `security` ≈ 2.5 | unit content test | IT-016 |
| Code, files, unit | SEC-040 | Every interpolated value validated (`unit_value`), calendar validated, units written atomically | `SEC-040` | – |
| Supply chain | SEC-015 | RelayInformer cloned and built as `nobody`; commit, git tree, uv.lock/pyproject hashes checked against `references/tool-pins.yaml` before root takes it over; uv from a hash-pinned wheel; verified once end to end in the developer environment | inventory test | – |
| Supply chain | SEC-037 | `n8watch.py inventory` → CycloneDX 1.6 (apt packages with `dpkg --verify`, RelayInformer vs pins, uv, Python libs, n8watch content hash); every run records the tool versions; release: full hashed lockfile (`pip install --require-hashes`), SBOM, SHA256SUMS, optional GPG signature | `SEC-037` | – |
| Tests | SEC-043 | Exit 0 / 1 / 2; release gate blocks on 1 and 2 ("NOT RUN"); machine-readable results with tester and environment | forced fail / not-run | IT-019/IT-020 |
| Tool processes | SEC-028 | Exit code of every tool recorded (`tool_errors` in result.json, banner in the report) | `SEC-028` | – |
| Tool processes | SEC-029 | Output streamed and capped at 64 MiB, tool group stopped on overflow | `SEC-029` | – |
| Tool processes | SEC-033 | Own process group (no terminal), timeout stops the whole group (TERM, then KILL) | `SEC-033` | IT-014 |
| Tool processes | SEC-036 | Tools by absolute path from the fixed system path only, root-owned binaries; allowlisted environment | tool path tests | – |
| Parsers | SEC-030 | XML: size limit, no ENTITY, only a bare DOCTYPE, element and depth limits | `SEC-030` | IT-015 |
| Parsers | SEC-031 | JSON: size and depth limit before parsing, type check; refused output listed in `parse_errors` | `SEC-031` | IT-015 |
| Configuration, scope | SEC-035 | Strict schema (`scripts/config_schema.py`): unknown keys, types, ranges | `SEC-035` | – |
| Configuration, scope | SEC-038 | /16 per network, 65 536 addresses in total, `--target` ≤ 1024 entries; larger only with `scope.allow_large` | `SEC-038` | – |
| Configuration, scope | SEC-022/023 | DC scope check, authentication allowlist; credentialed access fixed to the scope of the run before the first logon | `ST-008`, `SEC-023` | IT-011/IT-012/IT-013 |
| Results | – | A finding closes only for hosts the check really covered – per service and instance; NSE output is checked for a usable result; failed, cut-off or unparsable tool output never counts as "fixed" | self-test `AUD-001` | – |
| Results | – | Device identity: SMB name + domain; the same name on several addresses at once is an identity conflict and closes only once every address was checked | self-test `AUD-002` | – |
| Audit trail | – | Run events (start, end, infrastructure exceptions) as syslog to the SIEM (TCP or TLS with certificate check), queued while it is unreachable | self-test `AUD-008` | – |

## Known limits and defaults

- Default: certipy runs although it cannot verify the DC
  certificate (risk: a man-in-the-middle between scanner and DC could relay or crack the NTLM response; the password
  itself is not sent). Every result records it; `ad.unverified_ldap_tools: []` switches it off. NetExec LDAP stays off.
- Default: the MSSQL EPA check logs on to every SQL instance in the scan scope (exclusions never), not only
  to the allowlist – otherwise unprotected instances stay undetected. `mssql_epa.only_allowlist: true` restricts it.
- The pinned RelayInformer commit depends on two git-sourced Python packages (impacket, oscrypto) pinned by commit
  in its uv.lock; uv verifies hashes only for registry packages.
- The systemd hardening (capability set, system call filter) is checked offline with `systemd-analyze`; on the
  scanner itself run `tests/integration_test.py` (IT-016).
- The core's own trust self-check catches misconfiguration; protection against swapped code comes from the caller
  (systemd unit with the root-owned path).
