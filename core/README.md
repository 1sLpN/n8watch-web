# n8watch

<p align="center"><img src="assets/n8watch-banner.png" alt="n8watch – scans while you sleep · read-only network audit · again and again" width="900"></p>

n8watch is a read-only internal network audit for Kali Linux. It checks a fixed scope on a schedule for
well-known weaknesses (SMB and LDAP signing, AD CS ESC1/6/8/16, cleartext services, legacy protocols,
end-of-life systems …), compares every run with the previous ones and writes a single self-contained HTML report.

It is meant for continuous, long-term monitoring of your internal network – not just in the gap between two
penetration tests: did the fixes stick, did something come back, did a new host show up with the same old problem?

## What it does – and what it doesn't

**Read-only.** No exploits, no brute force, no coercion, no packet capture, no ARP packets.
The only listening step is passive NBT-NS/LLMNR/mDNS detection (like `Responder -A`), which sends nothing.

Authenticated checks (SMB, LDAP, AD CS, MSSQL) use a single low-privileged domain account.

## Requirements

- Kali Linux (also works in WSL2) with root
- `nmap`, `netexec`, `certipy-ad`, `onesixtyone`, `smbclient`, `impacket`, `python3-ldap3`, `python3-yaml`
- optional: [RelayInformer](https://github.com/zyn3rgy/RelayInformer) for the MSSQL EPA check

`install.sh` checks and installs all of these interactively.

## Quick start

```bash
sudo ./install.sh                                          # packages, config, credentials – asks for everything
sudo ./scripts/n8watch.py check-creds                      # one test login of the audit account
sudo ./scripts/n8watch.py run --profile full               # full run
sudo ./scripts/n8watch.py report --days 7                  # weekly report with comparison and history
sudo ./scripts/n8watch.py report --run latest --reevaluate # re-evaluate the last run with the current checks
sudo ./scripts/n8watch.py report --run all --reevaluate    # re-evaluate all stored runs (e.g. after an update)
sudo ./scripts/n8watch.py install-schedule                 # systemd timer for unattended runs
python3 tests/selftest.py --html /tmp/selftest.html        # offline self-test, no network needed
```

| What        | Where                                                        |
|-------------|--------------------------------------------------------------|
| Config      | `/etc/n8watch/scope.yaml` (template: `config/scope.example.yaml`) |
| Credentials | `/etc/n8watch/creds.env` (mode 0600)                         |
| Runs, reports | `/var/lib/n8watch/`                                        |

## Security model

n8watch runs as root and holds a domain account. These rules are enforced, not just recommended. Every measure and
the test that proves it: [docs/HARDENING.md](docs/HARDENING.md). Found a vulnerability? See [SECURITY.md](SECURITY.md).

**Layout**

| Path | Content | Protection |
|---|---|---|
| `/opt/n8watch` | code (install.sh copies it there) | root-owned incl. every parent folder, else timers refuse to start |
| `/etc/n8watch` | `scope.yaml`, `creds.env`, allowlist, domain CA | root-owned; `creds.env` 0600 regular file |
| `/var/lib/n8watch` | scan data, history, reports | root-owned, else the run stops before writing |
| `/var/log/n8watch` | `n8watch.log` (one line per run start/end) | 0600, for the SIEM |
| `/run/n8watch` | password files, NetExec work folder (tmpfs) | 0700, one subfolder per timer unit; removed after every run, on abort and by systemd |
| `/opt/RelayInformer`, `/opt/n8watch-tools/uv` | pinned external tools | built unprivileged, verified, then root-owned |

**Credentials**
- No password on any command line: NetExec and rpcclient read it from 0600 files with random names in
  `/run/n8watch`; certipy and RelayInformer get it on stdin (their getpass prompt, no terminal).
- Masked everywhere: terminal, `run.log`, raw output, `result.json`, report. A final sweep masks it in every file of
  the run, also in files the tools write themselves.
- The run's folder below `/run/n8watch` is removed at the end, on errors, Ctrl+C and SIGTERM; for timer runs systemd
  removes it after a crash too. Every timer unit has its own folder, so one that ends never touches a running scan.

**Where the account logs on** – `scope.include` = scan scope, `scope.exclude` = never touched,
`ad.auth_scope` / `ad.auth_scope_file` = administratively maintained allowlist. Without it only `ad.dc_ip` gets a
logon; the SMB banner only narrows the list. `ad.dc_ip` must be in scope. SSH check only with an allowlist.
Exception: the MSSQL EPA check logs on to every SQL instance in the scan scope, also outside the allowlist, unless
`mssql_epa.only_allowlist: true` is set.

**Credential gate** – one logon at the DC before any other logon. A wrong password, a locked, disabled or expired
account or no answer from the DC stops every further logon of the run; the report shows the reason.

**LDAP** – default client ldap3: LDAPS (or StartTLS) with the domain CA (`ad.ldaps_ca`) **and** the certificate name
(`ad.dc_name`). Expired, foreign-CA or wrong-name certificates are refused before anything is sent; no fallback to
unprotected LDAP. NTLM over TLS carries the channel binding token (RFC 5929), so DCs that
enforce LDAP channel binding accept the logon. certipy (ADCS checks) cannot verify the DC certificate; it runs by default and is recorded as
unverified in the result – `ad.unverified_ldap_tools: []` switches it off. NetExec LDAP only via
`ad.unverified_ldap_tools: [certipy, nxc]`. The MSSQL EPA check logs on to every instance in the scan scope;
`mssql_epa.only_allowlist: true` restricts it to the allowlist.

**Processes and input** – tools only by absolute path from the system path (root-owned binary), allowlisted
environment, own process group: a timeout stops the tool and all its children, output is capped (64 MiB), exit codes
are recorded and shown in the report. Tool output is untrusted: XML without DTD/entities and with size/element/depth
limits, JSON with size/depth limits.

**Configuration** – strict schema: unknown keys, wrong types and out-of-range values stop n8watch. Networks larger
than /16 or more than 65 536 addresses only with `scope.allow_large: true`.

**Timers** – `install-schedule` refuses unprotected code; units are hardened (`ProtectSystem=strict`, capability set
limited to raw sockets / interfaces / low ports, tmpfs runtime folder, system call filter; `systemd-analyze security`
≈ 2.5). Every value written into a unit is validated.

**Supply chain** – apt packages from the signed archive; RelayInformer and uv pinned in
`references/tool-pins.yaml` (commit, git tree, lock hashes, wheel hashes) and built as `nobody`.
`n8watch.py inventory --json sbom.json` lists what is installed, checks it (`dpkg --verify`, pins) and writes a
CycloneDX SBOM; every run records the tool versions it used.

**Tests**
- `sudo python3 tests/security_test.py [--json results.json --tester developer|independent]` – offline, 0 / 1 failed /
  2 not complete.
- `sudo python3 -I /opt/n8watch/tests/integration_test.py --config /etc/n8watch/scope.yaml --target … --dc … --sql …
  --outside … --excluded … --systemd --tester … --json …` – IT-001…IT-020 with the real tools on the scanner.
- `tools/release.sh` – a release only if every gate passed (lockfile, secrets, gitleaks, pip-audit, tests, security
  tests as root, SBOM); results and checksums bound to the archive.

## The report

- **Exposure score** 0–100 per group (relay/MitM, Active Directory, cleartext & legacy, attack surface),
  always shown with coverage – a low score with low coverage means *unknown*, not *safe*.
- **Grid and table** of all 63 findings with status *open*, *review*, *no finding*, *info*, *not checked / manual*.
- **History** per finding and per host over the last runs.
- **Host inventory** – devices are tracked by the name they report themselves (SMB, or a TLS certificate that
  lists the host's own IP in its SAN), otherwise by IP. Reverse DNS is deliberately ignored.
- Light/dark mode, printable, one HTML file without external dependencies.

### Screenshots

The screenshots show the report of the built-in self-test (fixture data, no real network).

<p align="center"><img src="docs/screenshots/overview.png" alt="Report overview with exposure score per group" width="900"></p>
<p align="center"><img src="docs/screenshots/grid.png" alt="Grid of all findings, grouped" width="900"></p>
<p align="center"><img src="docs/screenshots/finding-detail.png" alt="Finding detail with comparison, risk and mitigation" width="900"></p>

To see a full example report, run the self-test and open the HTML file:

```bash
python3 tests/selftest.py --html /tmp/selftest.html
```

Technical details – what runs when, and how each finding is decided: [docs/TECHNICAL.md](docs/TECHNICAL.md)

## Layout

```
scripts/n8watch.py      entry point: run, report, status, compare, …
scripts/collectors.py   nmap, NetExec, certipy, RelayInformer, passive listener
scripts/sysvol.py       reads SYSVOL/NETLOGON (list and read only) and masks passwords
scripts/checks.py       evaluation per finding (NWATCH-001 … 063)
scripts/selection.py    which checks run (active checks, scan profiles) and the steps they need
scripts/scoring.py      exposure score
scripts/changes.py      run-to-run comparison, device identity
scripts/history.py      history per finding and host
scripts/inventory.py    device history (first / last seen)
scripts/report.py       HTML report
scripts/webversions.py  versions of Exchange, vCenter and ASP.NET without a logon
scripts/passive.py      passive listener (NBT-NS, LLMNR, mDNS) – sends nothing
scripts/siem.py         audit and run events as syslog to the SIEM
scripts/deadline.py     one time limit for a whole network conversation (SIEM, e-mail)
scripts/trust.py        trust check of code, interpreter and configuration
scripts/supplychain.py  pinned third-party tools (RelayInformer) – verified before use
scripts/config_schema.py strict configuration schema
scripts/ui.py           terminal output
catalog/                finding catalogue, descriptions, mitigations
references/             validation on Kali, single tests, finding mapping, tool pins
tests/selftest.py       self-test with fixtures (offline)
tests/security_test.py  security tests (offline, root)
tests/integration_test.py tests on a real scanner
tools/make-logo.py      logo and banner
```

## Legal

Only use n8watch on networks you are explicitly authorised to test by their owner.
Even read-only scans and logins with an audit account can be illegal without permission and will trigger alerts.
Use at your own risk, without warranty (see [LICENSE](LICENSE)).

## Acknowledgments

n8watch is mostly glue. The real work is done by these projects – thank you to everyone who builds and maintains them:

| Project | Used for |
|---------|----------|
| [Nmap](https://nmap.org) | host discovery, port and service scans, NSE scripts (SMB, RDP, SSH, TLS certificates …) |
| [NetExec](https://github.com/Pennyw0rth/NetExec) | SMB, LDAP and MSSQL checks with the audit account |
| [Certipy](https://github.com/ly4k/Certipy) | AD CS enumeration (ESC1, ESC6, ESC8, ESC16) |
| [Impacket](https://github.com/fortra/impacket) | SMB session enumeration over RPC |
| [RelayInformer](https://github.com/zyn3rgy/RelayInformer) | MSSQL Extended Protection (EPA) check |
| [onesixtyone](https://github.com/trailofbits/onesixtyone) | SNMP community check |
| [PyYAML](https://pyyaml.org) | configuration and finding catalogue |
| [Responder](https://github.com/lgandx/Responder) | inspiration for the passive NBT-NS/LLMNR/mDNS listener (analyze mode) |
| [Kali Linux](https://www.kali.org) | the platform it all runs on |

The AD CS checks build on the research by Will Schroeder and Lee Christensen
([Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/)) and everyone who added to it since.

Thanks to the penetration testers whose work inspired the finding catalogue.

The banner uses the figlet fonts *ANSI Shadow* and *Calvin S* and is rendered with DejaVu Sans Mono.

n8watch itself was written together with [Claude](https://claude.ai) by Anthropic – from the first scan step
to the report, the self-test and this README.

All of these projects have their own licenses; n8watch does not bundle any of them.

## License

Copyright (C) 2026 n8watch contributors

n8watch is licensed under the **GNU Affero General Public License v3.0** (AGPL-3.0-only) – see [LICENSE](LICENSE).

In short:

- **Allowed:** use it anywhere – at home, in your company, as a consultant –, read and change the code, share it,
  also commercially.
- **Condition:** if you share n8watch or a changed version, or let others use a changed version over the network
  (e.g. a hosted console), you must make its complete source code available to them under the same license.

No warranty. The third-party tools n8watch runs (nmap, NetExec, certipy, RelayInformer …) keep their own licenses and
are not part of n8watch.
