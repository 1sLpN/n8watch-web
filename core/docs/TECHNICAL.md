# n8watch – technical documentation

For technicians and penetration testers who want to know exactly **what** n8watch does, **when** and **how** – and
**why** a finding ends up as *open*, *review* or *no finding*. Everything here is derived from the code in `scripts/`;
if in doubt, the code is right.

Contents

1. [Principles](#1-principles)
2. [Architecture and data flow](#2-architecture-and-data-flow)
3. [Lifecycle of a run](#3-lifecycle-of-a-run)
4. [The steps in detail](#4-the-steps-in-detail)
5. [Status model](#5-status-model)
6. [Decision logic per finding](#6-decision-logic-per-finding)
7. [Comparison between runs](#7-comparison-between-runs)
8. [Exposure score](#8-exposure-score)
9. [Reproducing and verifying a result](#9-reproducing-and-verifying-a-result)
10. [Limits and known pitfalls](#10-limits-and-known-pitfalls)

---

## 1. Principles

| Rule | What it means in practice |
|---|---|
| **Read-only** | No exploits, no brute force, no coercion, no relay, no poisoning. Nothing is written on targets (`--no-write-check` for shares). |
| **No capture, no ARP** | No pcap/tcpdump. Host discovery runs with `--disable-arp-ping`. The only listening step (`listen`) opens UDP sockets and reads queries addressed to broadcast/multicast – it sends nothing. |
| **Fixed scope** | Targets come only from `scope.include` minus `scope.exclude`. `--target` must lie inside the scope, otherwise the run aborts. |
| **One low-privileged account** | Authenticated checks use one regular domain user. The password never appears on a command line (`ps`) – NetExec reads it from a file, rpcclient from an auth file. |
| **Own comparison only** | A run is compared with the tool's own previous runs, never with imported results. |
| **"No finding" must be earned** | `RESOLVED` is only set when the check ran with data. Missing tools, credentials or steps give `NOT_CHECKED`, not `RESOLVED`. A run without live hosts aborts without evaluation. |

Deliberately not automated: NWATCH-010 (Kerberos user enumeration), NWATCH-024 (ARP spoofing), NWATCH-036/037 (STP),
NWATCH-039 (PetitPotam). NWATCH-043 (NTLM reflection) and NWATCH-044 (SSH with domain credentials) are off by default.

---

## 2. Architecture and data flow

```
scope.yaml + creds.env
        │
        ▼
n8watch.py run ──► collectors.py ──► raw/*.txt|xml   (unchanged tool output)
        │                │
        │                ▼
        │          data model (dict) ──► result.json
        │                │
        │                ▼
        │          checks.evaluate() ──► findings [{id, status, affected, note, method, v}]
        │                │
        ▼                ▼
   inventory.py    report.py ◄── scoring.py, changes.py, history.py, catalog/*.yaml
                         │
                         ▼
                   report.html (one file, offline)
```

| Module | Responsibility |
|---|---|
| `n8watch.py` | CLI, configuration, step order, locking, time windows, test runs, report commands |
| `collectors.py` | Calls nmap, NetExec, onesixtyone, certipy, rpcclient, RelayInformer; parses their output |
| `webversions.py` | Versions of Exchange, vCenter and ASP.NET over HTTP(S), no logon |
| `passive.py` | Passive listener for NBT-NS/LLMNR/mDNS |
| `siem.py` | Audit and run events as syslog, queued while the receiver is away |
| `deadline.py` | One time limit for a whole network conversation |
| `checks.py` | Turns the data model into findings – **all decision logic lives here** |
| `evidence.py` | What a tool or the directory answered for one affected entry: kept at the end of a run, shown by the console |
| `scoring.py` | Exposure score per group and overall |
| `changes.py` | Comparison with the previous run, device identity |
| `history.py` | History per finding/host over several runs |
| `inventory.py` | Device history ("first seen") in `inventory.json` |
| `report.py` | HTML report |

Files of a run (`/var/lib/n8watch/runs/<YYYYmmdd-HHMMSS>_<profile>/`):

| File | Content |
|---|---|
| `result.json` | complete data model incl. `findings` (root only) |
| `raw/` | unchanged output of every tool, one file per call (`nmap_tcp.xml`, `nxc_smb_banner.txt`, …) |
| `run.log` | full command lines (password as `********`) with timestamps |
| `report.html` | report of this run |

---

## 3. Lifecycle of a run

### 3.1 Profiles and steps

Fixed step order: `listen → discovery → tcp → udp → smb → snmp → ldap → certipy → mssql → wpad → egress`

| Invocation | Steps | Counts as previous run? |
|---|---|---|
| `run --profile discovery` | discovery, tcp (top 100 ports, **no** versions/scripts) | no (not `full`) |
| `run --profile full` | all steps | **yes** |
| `run --only <steps> [--target …]` | only the named steps – a **test run** (`_test`) | no |

If `--target` contains a network (> 4 addresses) and `discovery` is not selected, discovery is added automatically
(otherwise every address would count as alive). A test run does not touch the DC unless the DC itself is a target.

### 3.2 Before the first packet

1. Load configuration (old German keys are mapped), check the scope (`ipaddress` raises on typos).
2. Check the time window (`schedule.scan_windows`); outside → abort unless `--force`.
3. Lock file `<output_dir>/.lock` (`flock`) – only one run at a time.
4. Remove leftovers of hard-killed runs (NetExec work folder with credentials).
5. SIGTERM/SIGHUP are handled like Ctrl+C, so the cleanup runs.

### 3.3 Timing and limits

| Limit | Default | Effect |
|---|---|---|
| `scan.max_rate` | 300 pkt/s | upper bound for every nmap call |
| `scan.timing` | T3 | nmap timing template |
| `scan.budget_minutes.tcp/udp` | 120 / 45 | nmap is stopped after this; finished hosts count, the rest is listed as "not scanned" |
| `scan.host_timeout_minutes` | 20 | per host in the TCP scan |
| `scan.tcp_max_retries` | 2 | retries per port |
| `scan.nxc_timeout` | 30 s | NetExec `--timeout` per connection |
| `scan.nxc_per_host_seconds` / `nxc_workers` | 120 s / 16 | share/user/session calls run per host in parallel, each with its own limit – a hanging host (CLOSE-WAIT) cannot block the run |
| `passive.min_seconds` | 300 | minimum listening time; runs in parallel, only extends the run if it is shorter |

### 3.4 After the last step

1. `checks.evaluate()` → findings, written into `result.json`.
2. `inventory.json` is updated (device first seen).
3. Report: compared with the latest previous `full` run (test runs are compared with nothing).
4. NetExec work folder (`HOME` per run, contains its DB with cleartext credentials) is deleted.

---

## 4. The steps in detail

Columns: **sends** = packets/logons towards targets · **traces** = what defenders will see · **raw** = files in `raw/`.

### listen – passive name resolution
- **How:** UDP sockets on 137, 5355 (joins 224.0.0.252) and 5353 (joins 224.0.0.251); parses incoming *queries* only.
- **Sends:** nothing. **Traces:** none. **Stored:** sender IP, protocol, count, up to 10 requested names.
- **Skipped** under WSL2 NAT (broadcasts never reach the VM). Port in use (nmbd, avahi) → `ERROR` for that protocol.

### discovery – who is alive
```
nmap -sn -n --disable-arp-ping -PE -PP -PS21,22,23,80,135,139,443,445,3389,8080 -PA80,443 -T3 --max-rate 300
```
- Plus reverse DNS for all scope addresses, **directly at the DC** (own UDP PTR queries, 1 s timeout), fallback `nmap -sL`.
- Addresses with a PTR record that did not answer to ping get a quick probe
  (`nmap -sS -Pn --max-retries 1 --host-timeout 30s -p <typical ports> --open`). Only hosts with an open port are kept.
- **Traces:** firewall/IDS, DNS log of the DC. **Raw:** `nmap_discovery.xml`, `nmap_dnsprobe.xml`.

### tcp – ports, versions, scripts
```
nmap -sV --version-light --script smb2-security-mode,smb-protocols,rdp-enum-encryption,ftp-anon,ssh2-enum-algos,
     ssh-auth-methods,sshv1,http-title,http-ntlm-info,ms-sql-ntlm-info,ssl-cert --script-args ssh.user=n8watch-probe
     -sS -n -Pn -T3 --max-rate 300 --max-retries 2 --defeat-rst-ratelimit --host-timeout 20m -p <top 1000 + extra>
```
- Ports 2000/5060 are excluded by default (SIP/SCCP helpers of firewalls answer them for every host).
- **Logons:** `ftp-anon` (anonymous FTP), `ssh-auth-methods` (auth method "none" as `n8watch-probe`, no password).
- **Traces:** RDP connection events without logon, FTP "anonymous", auth.log `n8watch-probe … [preauth]`,
  web access logs with user agent "Nmap Scripting Engine". **Raw:** `nmap_tcp.xml`.
- **Web versions** (`webversions.py`, not in profile `discovery`): afterwards hosts with 443, IIS or http.sys get ordinary
  HTTP requests without a logon – no exploit test, nothing is sent that ASP.NET would compile:
  - `/sdk/vimServiceVersions.xml` and, only if that is a vSphere API, `RetrieveServiceContent` on `/sdk`;
  - on IIS: `/owa/`, `/owa/auth/logon.aspx` (ports 80/443), the start page with redirects inside the site,
    `n8watch-version-check.aspx` (does not exist) in `/`, `/RDWeb/` and up to 4 folders linked from the start page,
    a `WebResource.axd` script the page itself links to and, if ASP.NET is still not visible, `/n8watch-version-check`
    with and without a colon (ASP.NET refuses the colon with 400);
  - each site by address and with up to 6 host names of the device (reverse DNS, certificate, NTLM information), always
    sent to the device's own address. DNS aliases that appear in none of these are not found.
  - Limits: 8 s per request, 2 min per host, 15 min for all. **Traces:** web access logs with user agent `n8watch`.
    **Raw:** `web_versions.txt`.

### udp – UDP services
```
nmap -sU -n -Pn -T3 --max-rate 300 -p 53,111,123,137,161,623,1434,1900 --script dns-recursion,nbstat,ms-sql-info,rpcinfo --open
```
- `dns-recursion` sends one recursive query for an external name. **Raw:** `nmap_udp.xml`.

### smb – NetExec
| # | Call | Logon |
|---|---|---|
| 1 | `nxc smb <hosts>` – banner (OS, build, signing, SMBv1) | none |
| 1b | `nmap -sS -n -Pn -p 445 --script smb2-security-mode,smb-protocols` – only hosts whose banner and port scan leave SMBv1 or signing open. **Raw:** `nmap_smb.xml` | none |
| 2 | `nxc smb <host> -u '' -p '' --shares --no-write-check`, same as guest, plus `--users` – one call per host | null/guest |
| 3 | `nxc ldap <DCs>` – LDAP banner (signing, channel binding) | none |
| 4 | `nxc smb <DC> -u <user> -p <pw> -d <domain>` – NTLM logon. Also the credential gate at the start of the run: if it is rejected (wrong password, locked/disabled/expired account, no answer), no further logon follows in the whole run | audit account |
| 5 | NetrSessionEnum level 10 via `\pipe\srvsvc` (impacket) on the SMB hosts of the allowlist `ad.auth_scope` (domain members only with `ad.auth_members_only`); without an allowlist only the DC | audit account |
| 6 | `nxc smb <host> … --reg-sessions` (HKEY_USERS via remote registry, read) | audit account |
| 7 | `-M ntlm_reflection` – only if `checks.ntlm_reflection: true` | audit account |
| 8 | `nxc ssh <hosts> -u … -p …` – only if `checks.ssh_domain_creds: true` | audit account |

- If NetExec does not know `--no-write-check`, the share check is **skipped** (it would create/delete a folder).
- **Traces:** 4624 type 3 (incl. ANONYMOUS LOGON), 4625 for null/guest, 4776 at the DC; many logons of one account
  across hosts (lateral movement rules may fire).

### snmp
- `onesixtyone -c <communities> -i <hosts with UDP 161>` – one request per community and host.
- **Traces:** "authentication failure" logs/traps on many devices.

### ldap – AD queries (read only)
SYSVOL (NWATCH-055/056) is read over one SMB connection to the DC (impacket): list folders, open files with read access only,
search them in memory. No file reaches the scanner's disk; a password is replaced by `********` before anything is stored.
**Traces:** 4624/4776 at the DC, many reads in SYSVOL (5145 if detailed file share auditing is on).

Via python3-ldap3 over LDAPS 636 (or StartTLS with `ad.ldap_starttls`): DC certificate verified against `ad.ldaps_ca`, name
against `ad.dc_name`, NTLM with the channel binding token (RFC 5929 `tls-server-end-point`), no fallback. Without a CA the
LDAP checks are "not checked". NetExec LDAP (DC certificate not verified) only with `ad.unverified_ldap_tools: [certipy, nxc]`.
Both clients run the same queries:

| Query | Used for |
|---|---|
| domain object `ms-DS-MachineAccountQuota` | NWATCH-012 |
| `(sAMAccountName=krbtgt)` `pwdLastSet` | NWATCH-011 |
| enabled users with `servicePrincipalName` | NWATCH-013 |
| `userAccountControl` bit 524288 (trusted for delegation) without bit 8192 (DC) | NWATCH-014 |
| `MSSQLSvc/*` SPNs | mssql targets |
| enabled computers `operatingSystem operatingSystemVersion lastLogonTimestamp` | NWATCH-038 |

krbtgt fallback chain: `pwdLastSet` → if 0: replication metadata of `unicodePwd` (`msDS-ReplAttributeMetaData`, plus `msDS-KeyVersionNumber`) →
`rpcclient -A <authfile> -c "queryuser krbtgt"` (SAMR).

### certipy
- `certipy find -vulnerable -json …` with the audit account; the password goes in on stdin. May contact the CA (Web Enrollment) for ESC8.
- On by default although certipy cannot verify the DC certificate (recorded in the result); `ad.unverified_ldap_tools: []` switches it off.

### mssql – instances and EPA
1. Instances from: TCP 1433 in the port scan, SQL Browser (one 1-byte `CLNT_UCAST_EX` packet to UDP 1434 per host),
   `MSSQLSvc` SPNs (outside the scope → listed, not tested). Every instance in the scan scope is tested;
   `mssql_epa.only_allowlist: true` limits the logons to `ad.auth_scope`. At most 16 instances per host are taken from
   what the host itself reports; `mssql_epa.budget_minutes` (default 60) limits the step. What was not tested is listed
   and keeps its last state.
2. Per instance RelayInformer: TDS prelogin + up to 3 Windows logons of the audit account (normal, wrong/missing
   channel binding with TLS, wrong/missing service binding without TLS). No relay, no database permissions.
- **Traces:** SQL error log 18452/18456 with random host/program names, 4776 at the DC.

### wpad
- DNS resolution of `wpad.<domain>` and `wpad` with the system resolver.

### egress
- One TCP connect to port 445 of `scan.egress_test_host` (default portquiz.net).

---

## 5. Status model

| Status | Meaning | Counts in the exposure score |
|---|---|---|
| `OPEN` | weakness confirmed; affected entries in `affected` | 100 % |
| `REVIEW` | hit that needs a human decision (candidate, indication, partial protection) | 50 % |
| `RESOLVED` | check ran **with data** and found nothing ("No finding") | 0 % |
| `INFO` | found, but intended/low relevance (e.g. DNS recursion on DCs) | 0 % |
| `MANUAL` | can only be checked manually or the scanner position does not allow it | not checked |
| `NOT_CHECKED` | step did not run, prerequisite missing, deliberately disabled | not checked |
| `ERROR` | step ran but failed or its output could not be parsed | not checked |

Order of evaluation for every finding:

```
prerequisite missing (step not run, no creds, tool missing)  → NOT_CHECKED / MANUAL
step ran but failed or unparsable                            → ERROR
data present: condition met                                  → OPEN (or REVIEW for candidates)
data present: condition not met                              → RESOLVED
afterwards: ID in checks.disabled                            → NOT_CHECKED ("disabled in the configuration")
afterwards: host hit a time limit                            → note "incomplete – time limit hit on …"
```

"Fixed" is not a status. The report shows it only in the comparison, when a device was affected in the previous run,
was seen again in this run and is no longer affected (see [7](#7-comparison-between-runs)).

---

## 6. Decision logic per finding

`full` = profile `full` or a test run with step `tcp`, and the TCP scan actually ran.
Unless stated otherwise: **no data → NOT_CHECKED**, **condition not met → RESOLVED**.

### Relay & man-in-the-middle

| ID | Source | OPEN when | Verify manually |
|---|---|---|---|
| 001 SMB signing | nxc smb banner and nmap `smb2-security-mode` | `signing:False` or nmap "not required"; `signing:True` next to `SMBv1:None` (NetExec 1.5) counts only if nmap confirms it | `nxc smb <ip>` |
| 005 NBT-NS | listen, UDP 137 | at least one sender in the own /24. **REVIEW** if nothing seen (indication, not proof). **MANUAL** if listen did not run or the scanner is not in a scope segment | `sudo responder -I eth0 -A` |
| 006 LLMNR | listen, UDP 5355 | as 005 | as 005 |
| 007 mDNS | listen, UDP 5353 | as 005 | as 005 |
| 008 NTLM allowed | NTLM logon of the audit account at the DC | logon succeeds (`[+]`) | `nxc smb <dc> -u <u> -p <pw>` |
| 026 WPAD | DNS | `wpad.<domain>` or `wpad` resolves | `nslookup wpad.<domain>` |
| 027 AD CS ESC8 | certipy | certipy reports ESC8 for a CA | `certipy find … -vulnerable -stdout` |
| 039 PetitPotam | – | always NOT_CHECKED (coercion) | `nxc smb <dc> -M coerce_plus` (with approval) |
| 041 LDAP channel binding | nxc ldap banner | `channel binding` present and not `Always` | `nxc ldap <dc>` |
| 042 LDAP signing | nxc ldap banner | `signing` is `None`/`False`/`not required` | `nxc ldap <dc>` |
| 043 NTLM reflection | nxc `-M ntlm_reflection` (opt-in) | module reports vulnerable hosts | – |
| 046 SMB outbound | TCP connect 445 → egress host | connection succeeds | `nc -vz portquiz.net 445` |
| 047 MSSQL EPA | RelayInformer per instance | EPA `Allowed` or `Off`. **REVIEW**: `Required` without enforced TLS (service binding only). Required + TLS enforced → ok. Errors are listed but **do not count**; entries in `mssql_epa.verified` count as verified | `relayinformer mssql --target <ip> --user <dom>/<u>` + registry `ExtendedProtection` |

### Active Directory & identity

| ID | Source | OPEN when | Verify manually |
|---|---|---|---|
| 009 Session enumeration | NetrSessionEnum + `--reg-sessions` | NetSessionEnum is allowed for the audit account (even without foreign sessions), or the remote registry returns logged-on users other than the audit account | `nxc smb <ip> -u … --sessions` |
| 010 Kerberos user enum | – | always NOT_CHECKED (lockout risk) | – |
| 011 krbtgt age | LDAP/replication metadata/SAMR | age > `ad.krbtgt_max_age_days` (default 180). Unparsable date → ERROR | `Get-ADUser krbtgt -Properties PasswordLastSet` |
| 012 MachineAccountQuota | LDAP domain object | value > 0. Not readable → ERROR | `Get-ADDomain \| select -exp ms-DS-MachineAccountQuota` |
| 013 Kerberoasting | LDAP | any enabled user account with an SPN (no tickets requested – password strength not assessed) | `GetUserSPNs.py <dom>/<u>` (listing only) |
| 014 Unconstrained delegation | LDAP UAC 524288 | any account except DCs | `Get-ADComputer -Filter {TrustedForDelegation -eq $true}` |
| 029 AD CS ESC1 | certipy | template with ESC1. **REVIEW** if certipy reports other template ESCs (ESC2/3/4/…) but no ESC1 | `certipy find … -vulnerable` |
| 044 SSH with domain account | nxc ssh (opt-in) | logon with the audit account succeeds | `ssh <dom>\\<u>@<ip>` |
| 049 AD CS ESC6/ESC16 | certipy | ESC6 **and** ESC16 on the same CA. **REVIEW** if only one of them (mitigated by strong certificate mapping on patched DCs) | `certutil -config <CA> -getreg policy\EditFlags` |
| 050 Tier 0 not in Protected Users | LDAP (ldap3) | enabled account, also nested, in Domain/Enterprise/Schema Admins or Administrators and not (also nested) in Protected Users; groups recognised by RID, so localised names work | `Get-ADGroupMember 'Domain Admins' -Recursive` vs. `Get-ADGroupMember 'Protected Users' -Recursive` |
| 051 DCs accept NTLMv1 | LDAP + SYSVOL | LmCompatibilityLevel < 5 or not set (default 3) in the GPOs linked to the domain/OUs above a DC (disabled links, blocked inheritance and disabled computer settings respected; site links not read). GPOs with different values = **REVIEW**. Windows Server 2025+ has no NTLMv1 | `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa LmCompatibilityLevel` on the DC |
| 055 Passwords in GPOs | SYSVOL (SMB, read only) | filled `cpassword` in a file of Group Policy Preferences; never decrypted. Unreadable, locked or larger than 2 MB = **REVIEW**; it closes nothing that was found there before | `findstr /S /I /M cpassword \\<domain>\SYSVOL\<domain>\Policies\*.xml` |
| 056 Passwords in scripts | SYSVOL/NETLOGON (SMB, read only) | never OPEN – **REVIEW** for lines that match a pattern: `net use`/`net user`, `ConvertTo-SecureString … -AsPlainText`, `psexec`, `schtasks`, `sqlcmd`, `cmdkey` (almost certain), `password=`, `pwd=`, `kennwort=` … (possible). Variables, prompts and placeholders do not count. In front of the masked password only command, option names, paths and account are shown | open the file |
| 057 AS-REP roasting | LDAP UAC 4194304 | any enabled user account with the flag | `Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}` |
| 058 Weak flags | LDAP UAC 32, 128, 2097152 | any enabled user or computer account with one of the flags (trusts left out) | `Get-ADUser -Filter {PasswordNotRequired -eq $true}` |
| 059 Passwords in text fields | LDAP description, info, comment (ldap3) | never OPEN – **REVIEW**: account and field, never the text | `Get-ADUser <u> -Prop description,info,comment` |
| 060 LAPS | LDAP (ldap3) | active Windows computer (no DC, no cluster name) without an expiry date of old or new LAPS. **REVIEW** if it is hybrid joined (`userCertificate` set): the password may be in Entra ID, which AD does not show | `Get-LapsADPassword <pc>`, Entra ID: Devices |
| 061 Admin accounts | LDAP | Tier-0 account without a logon for > `ad.admin_inactive_days` (90) or with a password older than `ad.admin_password_max_age_days` (365) | `Get-ADUser <u> -Prop LastLogonDate,PasswordLastSet` |
| 062 Password policy | LDAP domain object | minimum length < `ad.min_password_length` (12) or reversible encryption. Fine-grained policies are not visible | `Get-ADDefaultDomainPasswordPolicy` |
| 063 Account lockout | LDAP domain object | lockout threshold 0 (accounts are never locked). Fine-grained policies are not visible | `Get-ADDefaultDomainPasswordPolicy \| Select LockoutThreshold` |

### Cleartext & legacy systems

| ID | Source | OPEN when | Verify manually |
|---|---|---|---|
| 002 SMBv1 | nxc smb banner and nmap `smb-protocols` | `SMBv1:True` or nmap lists NT LM 0.12; `SMBv1:None` is no result, nmap decides | `nmap -p445 --script smb-protocols <ip>` |
| 003 RDP without NLA | nmap `rdp-enum-encryption` | `Native RDP` or `SSL` → `SUCCESS` | same script |
| 015 Telnet | nmap | 23/tcp open | `nc -v <ip> 23` |
| 016 SNMP communities | onesixtyone | host answers to a community from the list | `snmpwalk -v2c -c public <ip> system` |
| 019 Anonymous FTP | nmap `ftp-anon` | "Anonymous FTP login allowed" | `ftp <ip>` as anonymous |
| 020 FTP | nmap | 21/tcp open | – |
| 023 SNMP v1/v2c | onesixtyone + nmap UDP 161 | community answer (v1/v2c confirmed). **REVIEW** if UDP 161 only answers nmap's SNMPv3 probe | device configuration |
| 028 IMAP | nmap | 143/tcp open | – |
| 035 SSH outdated | nmap `sshv1`, `ssh2-enum-algos` | SSHv1, or one of: dh-group1-sha1, dh-gex-sha1, ssh-dss, 3des-cbc, arcfour*, blowfish-cbc, cast128-cbc, hmac-md5(-96), hmac-sha1-96 | `ssh-audit <ip>` |
| 038 End of life | nxc SMB build, nmap `-sV` product, LDAP `operatingSystemVersion` | build marked EoL in `WIN_BUILDS` (as of 12/2026) or name matches XP/Vista/7/8/2003/2008/2012/Samba 3. AD accounts without a logon > `ad.stale_computer_days` (90) are hidden | `Get-ADComputer -Filter * -Prop OperatingSystem*` |
| 045 Telnet CVE-2026-24061 | nmap `-sV` on 23/tcp | **REVIEW** if the product is GNU inetutils telnetd or unknown; other products are listed as not affected. No exploit test | check product/version on the device |
| 048 SSH password auth | nmap `ssh-auth-methods` | `password` is offered | `ssh -o PreferredAuthentications=none <ip>` |

### Attack surface & exposure

| ID | Source | OPEN when | Verify manually |
|---|---|---|---|
| 004 NetBIOS disclosure | nmap `nbstat` UDP 137 | host answers with a NetBIOS name | `nmblookup -A <ip>` |
| 017 SQL Browser | nmap UDP 1434 + direct Browser query | UDP 1434 open or the Browser answers | `nmap -sU -p1434 --script ms-sql-info <ip>` |
| 018 Anonymous SMB | nxc null/guest session | share list or user list without logon | `nxc smb <ip> -u '' -p '' --shares` |
| 021 MSSQL remote | nmap + SQL Browser + RelayInformer | 1433/tcp open or instance on a dynamic port found | – |
| 022 PostgreSQL | nmap | 5432/tcp open | – |
| 025 IIS default page | nmap `http-title` | title matches "IIS Windows / IIS7 / IIS8 / Internet Information Services" | browser |
| 030 Management interfaces | nmap `http-title` + keyword list | **REVIEW** (never OPEN): title contains idrac, ilo, vcenter, esxi, proxmox, synology, admin, login … | browser |
| 031 Printers | nmap | 9100, 515 or 631/tcp open | – |
| 032 RPC endpoint mapper | nmap | 135/tcp open | `rpcdump.py <ip>` |
| 033 rpcbind | nmap TCP + UDP 111 | 111 open (TCP and/or UDP) | `rpcinfo -p <ip>` |
| 034 Client isolation | derived from the TCP scan | another host in the scanner's own /24 (not .1/.254) has open TCP ports. **MANUAL** if the scanner's /24 is not in scope (e.g. WSL NAT) | – |
| 040 DNS recursion | nmap `dns-recursion` | a non-DC is recursive. **INFO** if only DCs are recursive | `dig @<ip> example.com` |
| 052 Exchange CVE | `X-OWA-Version` of /owa | build below 15.1.2507.69 (2016 CU23), 15.2.1544.41 (2019 CU14), 15.2.1748.46 (2019 CU15) or 15.2.2562.43 (SE), or an older CU. **REVIEW** if the build is not complete or the version is out of support | `Get-ExchangeServer`, `ExSetup.exe` file version |
| 053 vCenter CVEs | vSphere API, version and build | build below the first fixed one for at least one of the CVEs (8.0 U3m, 9.0.2.0300 and 9.1.2 fix all three), or 7.0. **REVIEW** for older versions | vSphere Client › Summary |
| 054 ASP.NET on IIS | error page, else the file date of `System.Web.dll` (parameter `t` of its `WebResource.axd` links) | build below 4.8.9366 (4.8.1), 4.8.4813 (4.8), 4.7.4152 (4.6.2–4.7.2) or 2.0.50727.8990, or file date before 1 Dec 2026 (the flaw was reported on 2 Dec, no earlier file can contain the fix). **REVIEW** if ASP.NET runs but shows neither, if the date is newer (an older update may have been installed late), or IIS gives no clear answer. HTTP headers never show the patch level. CVE-2026-105519 cannot be seen over the network | file version of `System.Web.dll` |

### Manual / switch-level

| ID | Status | Why |
|---|---|---|
| 024 ARP spoofing | MANUAL | would require active MitM → check Dynamic ARP Inspection on the switch |
| 036 STP disclosure | MANUAL | would require capturing BPDUs → check BPDU Guard/filter |
| 037 STP MitM | NOT_CHECKED | risk of network disruption |

### How "affected" entries look

`<ip>`, `<ip>:<port>`, `<ip> (<name>)` or a description without IP (e.g. `krbtgt: 230 days old`,
`template X (ESC1)`). Entries **with** an IP are compared per device, entries **without** an IP per text.

---

## 7. Comparison between runs

**Device identity** (`changes.idents`) – which key a host is tracked by:

1. **SMB name + SMB domain** from the NetExec banner, if not generic (e.g. `LOCALHOST`, `SAMBA`, `NAS`, `DISKSTATION`,
   `WORKGROUP`). Architecture decision (AUD-002): this is the asset identity – also after an address change (e.g. into
   the Wi-Fi) or a hardware replacement; MAC or AD objectGUID are not required. Findings follow the name; a successful
   check of the device under its new address closes them (AUD-001 rules apply). The same name in two domains is tracked
   by IP. The same name + domain on several IPs at once is one asset with an **identity conflict** (console host list
   and host page, report): a finding of that name closes only once every one of these addresses was checked without it.
   Accepted residual risk: a device that reports a foreign SMB name is taken for that device.
2. **TLS certificate** (nmap `ssl-cert`): subject CN or SAN DNS name – **only if the certificate lists the host's own IP**
   (`IP Address:<ip>` in the SAN). No wildcards, never the issuer.
3. **IP address**.

Reverse DNS is deliberately **not** used: stale and multiple PTR records would mix up devices.

**Change classes** per finding and device:

| Class | Condition |
|---|---|
| newly affected | device was seen in the previous run, not affected then, affected now |
| new device | device seen for the first time and affected |
| back again | device was not reachable last time, is back and affected |
| fixed | device was affected last time, **seen again now** and not affected |
| not seen | device was affected last time but is missing now → neutral, not "fixed" |
| measurement changed | the finding's check version (`CHECK_VERSION` in `checks.py`) differs → not compared |

A status change caused only by missing/new devices is marked as neutral.

---

## 8. Exposure score

```
points  = severity × spread × status
severity: critical 40 · high 20 · medium 10 · low 5 · info 0          (catalog/findings.yaml → severity)
spread:   1 host ×1 · 2–5 ×1.25 · 6–20 ×1.5 · >20 ×2 · count: domain → ×1
status:   OPEN 100 % · REVIEW 50 % · RESOLVED/INFO 0 % · MANUAL/NOT_CHECKED/ERROR → not checked
group   = min(100, sum of points)       groups: relay · ad · plain · surface
overall = highest group (aggregation: max) or average (aggregation: mean)
coverage = checked findings / all findings of the group; below 50 % the group counts as incomplete
```

A low score with low coverage means *unknown*, not *safe*. All values can be overridden in `scope.yaml` under `scoring:`.

---

## 9. Reproducing and verifying a result

1. **Look at the finding:** the detail panel shows the method (`method`), the note (`note`) and, per device, *why* it is
   affected – derived from the raw data (banner line, script output, certipy result). In the console, *Evidence* below an
   entry shows the lines themselves with command and time.
2. **Look at the raw data:** `runs/<run>/raw/` contains the unchanged tool output; `run.log` the exact command lines.
3. **Repeat a single step** against a single host (test run, does not count as previous run):
   ```bash
   sudo ./scripts/n8watch.py run --only smb --target 10.0.0.5 --force
   ```
4. **Re-evaluate without scanning** – after changing `checks.py` or the configuration:
   ```bash
   sudo ./scripts/n8watch.py report --run latest --reevaluate     # report only
   sudo ./scripts/n8watch.py report --run all --reevaluate        # all runs, saves new findings (backup .bak.json)
   ```
5. **Compare with a reference list** (one IP per line, e.g. from a penetration test):
   ```bash
   ./scripts/n8watch.py compare --finding NWATCH-001 --list smb-signing.txt
   ```
6. **Parser regression:** copy a raw file to `tests/fixtures/` (anonymised!), add an expectation to `tests/selftest.py`.

---

## 10. Limits and known pitfalls

| Situation | Effect | What to do |
|---|---|---|
| Scanner under WSL2 NAT | `listen` skipped, NWATCH-034 MANUAL, UDP less reliable | Kali VM in bridged mode or a dedicated device |
| Broadcast/multicast | `listen` only sees the scanner's own segment | place the scanner in each client VLAN you care about |
| Firewall between scanner and target | ports invisible → RESOLVED is only valid for the scanner's view | scan from the relevant segment |
| Versions from banners | backported patches keep old version numbers | treat version-based hits (038, 045) as candidates |
| RelayInformer and some SQL versions | may report "Off" although EPA is configured | verify via registry, add to `mssql_epa.verified` |
| German SQL Server | RelayInformer does not understand German error texts | `scripts/patch-relayinformer.sh` (applied by `install.sh`) |
| NetExec without `--no-write-check` | share check skipped (NWATCH-018 NOT_CHECKED) | update NetExec |
| Time budget reached | hosts listed as "not scanned", their findings are missing | raise `budget_minutes` or split the scope |
| Account lockout | opt-in checks (043, 044) and RelayInformer use the audit account | check `badPwdCount` after the first runs |
