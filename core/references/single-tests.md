# Single tests – tool by tool

With `--only` only one step runs, with `--target` only against specific targets. Both together are a
**test run**: it is stored under `runs/<time>_test/`, does not count as a previous run and does not appear in the weekly report.

```bash
sudo ./scripts/n8watch.py run --only <step> [<step> …] --target <ip|network> [--force]
```

- `--target` must be in scope and must not be excluded, otherwise the run aborts.
- If the domain controller is not among the targets, a test run does not touch it (no NTLM logon, no LDAP, no certipy).
- Every step prints in the console **which command** runs (`$ …`, password as `********`) and **what was found**.
- Raw output: `runs/<run>/raw/<tool>.txt` or `.xml`. Every rating can be traced back with it.
- `--force` overrides the time window – during the day only with approval.

Recommended order: from the most harmless to the most active. The only listening step is `listen` (passive, sends nothing, see below). Use a known system of your own as the target each time.

---

## Beforehand · credentials
`sudo ./scripts/n8watch.py check-creds` – exactly one SMB logon at the DC (password masked in the output).

## 0 · Self-test (offline)
`python3 tests/selftest.py` – no network traffic. Checks parsers and evaluation with test data.

## 1 · wpad – DNS
`run --only wpad --target <any IP in scope>`
- **Sends:** two DNS queries (`wpad.<domain>`, `wpad`) to the configured resolver.
- **Traces:** DNS log of the DC, nothing else.
- **Cross-check:** `nslookup wpad.<domain>`

## 2 · discovery – reachability
`run --only discovery --target <ip>`
- **Sends:** per target ICMP echo, ICMP timestamp, TCP SYN to 21/22/23/80/135/139/443/445/3389/8080, TCP ACK to 80/443.
  No ARP pings (`--disable-arp-ping`).
- **Additionally:** reverse DNS for all addresses – asks only the DNS server, not the hosts.
  Addresses with a DNS record are checked even if they do not answer to ping (after a short probe of typical ports).
  Off with `scan.dns_discovery: false`.
- **Traces:** firewall logs, possibly IDS. No logon.
- **Result:** does the host answer? If not, it is not checked any further in a real run.

## 3 · tcp – port scan with scripts
`run --only tcp --target <ip>`
- **Sends:** SYN to the top 1000 + extra ports (max. 300 packets/s), then version probes on open ports
  (nmap skips the print ports 9100–9107) and these scripts:
  `smb2-security-mode, smb-protocols, rdp-enum-encryption, ftp-anon, ssh2-enum-algos, ssh-auth-methods, sshv1, http-title, http-ntlm-info, ms-sql-ntlm-info, ssl-cert`.
- **Logons:** `ftp-anon` logs on to FTP anonymously (read only). `ssh-auth-methods` only asks for the methods.
  `rdp-enum-encryption` opens several RDP connections without logging on.
- **Traces:** firewall/IDS logs; Windows: possibly RDP connection events without logon; FTP log "anonymous".
- **Cross-check:** `nmap -Pn -p 445,3389 --script smb2-security-mode,rdp-enum-encryption <ip>`

## 4 · udp – UDP services
`run --only udp --target <ip>`
- **Sends:** UDP to 53, 111, 123, 137, 161, 623, 1434, 1900 with `dns-recursion` (one recursive DNS query), `nbstat`
  (NetBIOS status query), `ms-sql-info` (SQL Browser query), `rpcinfo`.
- **Traces:** no logon; DNS log.
- **Cross-check:** `nmap -sU -p 137,1434 --script nbstat,ms-sql-info <ip>`

## 5 · snmp – community strings
`run --only snmp --target <switch or printer>`
- **Sends:** one SNMP request per community from `scan.snmp_communities` (default 5) per host.
- **Traces:** wrong communities cause an "authentication failure" log entry or a trap on many devices.
- **Cross-check:** `onesixtyone -c communities.txt <ip>` or `snmpwalk -v2c -c public <ip> system`

## 6 · smb – NetExec (first logons!)
`run --only smb --target <DC-IP>` and then `--target <file server>`
- **Sends / logs on:**
  1. `nxc smb <target>` – banner only (OS, signing, SMBv1), no logon.
  2. Null session and guest: `--shares --no-write-check` – lists shares, **writes nothing**.
     If the NetExec version does not know `--no-write-check`, the step is skipped.
  3. `--users` as a null session on all SMB hosts.
  4. Only against DCs: `nxc ldap` – LDAP banner (signing, channel binding).
  5. With the audit account: one NTLM logon at the DC.
  6. With the audit account: `--sessions` and `--reg-sessions` on every SMB target.
  7. `ntlm_reflection` only if `checks.ntlm_reflection: true` is set (off by default).
- **Traces (Windows):** 4624 type 3 (also ANONYMOUS LOGON) or 4625 for guest/null; at the DC 4776 (NTLM validation).
  In the SIEM: one account logs on to many hosts → lateral movement rules may fire.
- **Cross-check:** `nxc smb <ip>` and `nxc smb <ip> -u '' -p '' --shares --no-write-check`
- **Afterwards:** check the audit account's `badPwdCount`.

## 7 · ldap – AD queries
`run --only ldap --target <DC-IP>`
- **How:** via `nxc ldap … --query` (also works with enforced LDAP signing and channel binding).
  Only if NetExec is missing it falls back to python3-ldap3 – which fails with "channel binding: Always".
- **Logs on:** six queries = six logons of the audit account at the DC, each read only:
  domain object (MachineAccountQuota), krbtgt (pwdLastSet), users with SPN, unconstrained delegation, MSSQL SPNs,
  enabled computer accounts (`dNSHostName operatingSystem operatingSystemVersion lastLogonTimestamp`) for end of life.
  If LDAP returns no krbtgt pwdLastSet, the replication metadata is read, and as a last resort
  `rpcclient -A <authfile> -c "queryuser krbtgt" <DC>` – a SAMR read query, password not in the process list.
- **Also read (ldap3):** all groups with their RID and parent groups and the accounts with adminCount=1 (NWATCH-050);
  the DCs, the GPO links and the GPOs (NWATCH-051) – then `GptTmpl.inf` of the GPOs that apply to the DCs, read with
  `smbclient //<DC>/SYSVOL -A <authfile> -c 'get …'` (read only, password not in the process list).
- **Also read (NWATCH-055 to 063):** account flags, description fields, LAPS expiry dates (never the LAPS password) and the password
  policy over LDAP; scripts and preference files in SYSVOL over SMB, only in memory. Passwords found are masked at once.
- **Traces:** 4624/4776 at the DC; many file reads in SYSVOL; LDAP queries are only visible if directory service access is audited.
- **Check:** the console must show `MAQ=…` and a date for krbtgt. If there is a warning, the
  output format differs from what is expected → look at `raw/nxc_ldap_query_krbtgt.txt`.
- **Cross-check:** `nxc ldap <dc> -u <user> -p "$PW" --query "(sAMAccountName=krbtgt)" "pwdLastSet"`

## 8 · certipy – AD CS
`run --only certipy --target <DC-IP>`
- **Logs on:** audit account via LDAP; reads templates and CAs. certipy may also contact the CA itself
  (e.g. Web Enrollment under `/certsrv/` for ESC8) – please check the CA's log during the first test.
- **Traces:** 4624 at the DC and possibly at the CA.
- **Cross-check:** `certipy find -u <user>@<domain> -p '<pw>' -dc-ip <dc> -vulnerable -stdout`

## 9 · mssql – EPA
`run --only mssql --target <SQL server>` (without a port scan port 1433 is assumed)
- **Logs on:** up to 3 Windows logons of the audit account per instance: one normal, two with deliberately
  wrong/missing channel or service binding values. No relay, no database permissions needed.
- **Traces:** SQL Server error log "Login failed … untrusted domain" (error 18452) with a random host/program name;
  at the DC 4776. The deliberate failures fail at the SQL Server, not at the DC – check `badPwdCount` anyway.
- **Cross-check:** `<RelayInformer>/Python/.venv/bin/relayinformer mssql --target <ip> --user <dom>/<user>`

## 10 · egress – SMB to the internet
`run --only egress --target <any IP in scope>`
- **Sends:** one TCP connection attempt on port 445 to `scan.egress_test_host` (default portquiz.net).
- **Traces:** firewall log (deny = good), possibly an IPS alert.

---

## Afterwards
1. A whole /24 with all steps: `run --profile full --force` with a test configuration (Kali validation, stage 3).
2. Look at `runs/<run>/report.html` and `run.log`, check the SIEM and `badPwdCount`.
3. Only then the complete run over all networks and the timers.

## Notes
- **Client isolation** (NWATCH-034) is derived from the TCP scan without extra traffic: if the scanner reaches other devices in its own /24 (without .1/.254), isolation is missing.
- **TCP**: the extra port list from `scan.tcp_extra_ports` is always checked in addition to the top ports.

## Step listen – passive listening (like Responder -A)
`sudo ./scripts/n8watch.py run --only listen` (duration: `passive.min_seconds`, default 300 s)
- **What happens:** n8watch opens UDP 137, 5355 (multicast 224.0.0.252) and 5353 (224.0.0.251) and only reads
  queries. **No packet is sent**, nothing is answered, no server is started
  (unlike Responder, which also opens SMB/HTTP/MSSQL servers in -A mode).
- **Stored:** per sender IP the protocol, the count and up to 10 requested names (`result.json` → `passive`).
- **Reach:** only the Kali's own segment. For further VLANs the Kali has to be placed there.
- **Rating:** queries seen → OPEN (affected senders). None seen → REVIEW (indication, not proof).
  Port in use (e.g. samba/nmbd on 137) → ERROR; check `systemctl stop nmbd` or avahi.
- **In a full run** `listen` runs in parallel from the start and only extends the run if it is shorter than the minimum duration.

## What the nmap scripts send (as of 12/2026)
Scripts only run on ports where the matching service was detected. No script logs on with a password.

| Script | Sends | Trace on the target |
|---|---|---|
| smb2-security-mode | SMB2 NEGOTIATE, reads the signing flags | no logon, usually no log |
| smb-protocols | one NEGOTIATE per dialect (SMB1 … 3.1.1) | several short connections on 445 |
| rdp-enum-encryption | X.224 connection requests with different security protocols (RDP, TLS, CredSSP) | RDP connection events, no 4625 |
| ftp-anon | logon as "anonymous", on success LIST on / | FTP log: anonymous logon attempt |
| ssh2-enum-algos | SSH KEXINIT, abort before authentication | auth.log: connection closed before authentication |
| ssh-auth-methods | authentication "none" as user `n8watch-probe` | auth.log: "authenticating user n8watch-probe … [preauth]" |
| sshv1 | protocol banner SSH-1 | connection entry |
| http-title | GET / (follows redirects) | access log with user agent "Nmap Scripting Engine" |
| http-ntlm-info | HTTP request with an NTLM type 1 header, reads the challenge (name, domain, build) | access log, status 401 |
| ms-sql-ntlm-info | TDS prelogin + NTLM type 1, reads the challenge | no complete logon |
| ssl-cert | one TLS handshake, reads the certificate (device name) | TLS connection without data |
| dns-recursion (UDP) | one recursive query for an external name | the DNS server resolves externally once |
| nbstat (UDP) | NetBIOS node status (like `nbtstat -A`) | none |
| ms-sql-info (UDP/TCP) | SQL Browser query, TDS prelogin | no logon |
| rpcinfo (UDP) | portmapper DUMP | none |

Plus `-sV --version-light`: short detection payloads (HTTP GET, TLS hello, generic lines) to open ports – the most common source of "strange" log lines.
