# Mapping findings → check method

Order as in the finding catalogue. "Auto" = fully automatic, "Cred" = needs the audit account,
"Off" = deliberately not automated (check manually).

| ID | Finding | Method | Type |
|---|---|---|---|
| NWATCH-001 | SMB signing not required | nxc smb banner `signing:False`, nmap smb2-security-mode | Auto |
| NWATCH-002 | SMBv1 enabled | nxc smb banner `SMBv1:True`, nmap smb-protocols (decides on `SMBv1:None`) | Auto |
| NWATCH-003 | RDP without NLA | nmap rdp-enum-encryption: native RDP/SSL accepted | Auto |
| NWATCH-004 | NetBIOS information disclosure | nmap nbstat UDP 137 | Auto |
| NWATCH-005 | NBT-NS MitM | step `listen`: UDP 137 passive (like Responder -A) – senders of NBT-NS queries/registrations | Auto (segment) |
| NWATCH-006 | LLMNR MitM | step `listen`: UDP 5355 / 224.0.0.252 passive – senders of LLMNR queries | Auto (segment) |
| NWATCH-007 | mDNS MitM | step `listen`: UDP 5353 / 224.0.0.251 passive – senders of mDNS queries | Auto (segment) |
| NWATCH-008 | NTLM allowed | nxc smb NTLM logon of the audit account at the DC | Cred |
| NWATCH-009 | Net session enumeration | NetrSessionEnum / nxc smb --sessions + --reg-sessions | Cred |
| NWATCH-010 | Kerberos user enumeration brute force | – (account lockout) | Off |
| NWATCH-011 | krbtgt password old | LDAP pwdLastSet, fallback replication metadata or `rpcclient queryuser krbtgt` (SAMR) > `krbtgt_max_age_days` | Cred |
| NWATCH-012 | MachineAccountQuota | LDAP ms-DS-MachineAccountQuota > 0 | Cred |
| NWATCH-013 | Kerberoasting | LDAP: enabled users with SPN (no TGS request) | Cred |
| NWATCH-014 | Unconstrained delegation | LDAP UAC 524288 without DCs | Cred |
| NWATCH-015 | Telnet | nmap port 23/tcp | Auto |
| NWATCH-016 | SNMP default communities | onesixtyone with `snmp_communities` | Auto |
| NWATCH-017 | MSSQL Browser | nmap UDP 1434 + direct SQL Browser query | Auto |
| NWATCH-018 | Anonymous SMB enumeration | nxc smb null/guest session --shares, --users | Auto |
| NWATCH-019 | Anonymous FTP | nmap ftp-anon | Auto |
| NWATCH-020 | FTP cleartext | nmap port 21/tcp | Auto |
| NWATCH-021 | MSSQL remote login | nmap port 1433/tcp + SQL Browser instances | Auto |
| NWATCH-022 | PostgreSQL remote login | nmap port 5432/tcp | Auto |
| NWATCH-023 | SNMP unencrypted | SNMP v1/v2c answers | Auto |
| NWATCH-024 | ARP spoofing | – (active MitM), manually: DAI on the switch | Off |
| NWATCH-025 | IIS default page | nmap http-title | Auto |
| NWATCH-026 | WPAD | DNS: wpad.<domain>, wpad | Auto |
| NWATCH-027 | AD CS ESC8 | certipy find -vulnerable | Cred |
| NWATCH-028 | IMAP cleartext | nmap port 143/tcp | Auto |
| NWATCH-029 | AD CS ESC1 | certipy find -vulnerable (further template ESCs in the note) | Cred |
| NWATCH-030 | Sensitive web interfaces | nmap http-title + keywords → REVIEW | Auto |
| NWATCH-031 | Printers directly reachable | nmap 9100/515/631 | Auto |
| NWATCH-032 | MSRPC endpoint mapper | nmap 135/tcp | Auto |
| NWATCH-033 | SunRPC portmap | nmap 111 tcp/udp | Auto |
| NWATCH-034 | Missing client isolation | derived: neighbours in the scanner's own /24 with open TCP ports (no ARP tool); scanner outside the scope → MANUAL | Auto |
| NWATCH-035 | SSH outdated | nmap sshv1 / ssh2-enum-algos (weak algorithms) | Auto |
| NWATCH-036 | STP information disclosure | – no capture; manually: BPDU Guard/filter on the switch | Off |
| NWATCH-037 | STP MitM | – (network disruption) | Off |
| NWATCH-038 | End-of-life OS/service | nxc smb OS/build + LDAP `operatingSystem` of all enabled AD computers (accounts without a logon > `stale_computer_days` hidden) | Auto/Cred |
| NWATCH-039 | PetitPotam | – (coercion), manually with approval | Off |
| NWATCH-040 | DNS amplification | nmap dns-recursion | Auto |
| NWATCH-041 | LDAP channel binding | nxc ldap banner `channel binding` ≠ Always | Auto |
| NWATCH-042 | LDAP signing | nxc ldap banner `signing:None` | Auto |
| NWATCH-043 | NTLM reflection | nxc -M ntlm_reflection (if the module exists) – off by default | Cred/Off |
| NWATCH-044 | SSH with domain credentials | nxc ssh – off by default (lockout risk for the audit account) | Cred/Off |
| NWATCH-045 | Telnet CVE-2026-24061 | GNU inetutils telnetd or unknown product → REVIEW, check the version manually | Auto |
| NWATCH-046 | SMB outbound | TCP connect 445 → `egress_test_host` | Auto |
| NWATCH-047 | MSSQL EPA | instances from port scan + SQL Browser + MSSQLSvc SPNs (scope only), RelayInformer per instance: Required + TLS enforced = ok, Required without TLS = review, Allowed/Off = open; `mssql_epa.verified` for manually confirmed instances | Cred |
| NWATCH-048 | SSH password authentication | nmap ssh-auth-methods | Auto |
| NWATCH-049 | AD CS ESC6/ESC16 (CA) | certipy find -vulnerable; both together = open, each alone = review | Cred |
| NWATCH-050 | Tier-0 accounts not in Protected Users | LDAP: group RIDs via primaryGroupToken, memberOf of accounts with adminCount=1 (nested groups resolved); only enabled accounts in Domain/Enterprise/Schema Admins or Administrators count |
| NWATCH-051 | DCs accept NTLMv1 | LDAP: DCs, gPLink of the domain and the OUs above the DCs, GPO flags; GptTmpl.inf of these GPOs from SYSVOL (smbclient, read only): LmCompatibilityLevel < 5 or not set = open; Windows Server 2025+ = no NTLMv1 |
| NWATCH-052 | Exchange CVE-2026-42897 | build in the `X-OWA-Version` header of /owa (no logon) against the fixed builds; build not complete = review | Auto |
| NWATCH-053 | vCenter CVE-2026-59310/-123890/-123903 | vSphere API `RetrieveServiceContent` (no logon): version and build against the fixed builds | Auto |
| NWATCH-054 | ASP.NET on IIS CVE-2026-142748 | ordinary GETs by address and known host names: build in the ASP.NET error page or file date of `System.Web.dll` in `WebResource.axd` links; ASP.NET without either = review; no exploit test | Auto |
| NWATCH-055 | Passwords in Group Policy Preferences | SYSVOL over SMB (read only, in memory): filled `cpassword` in Groups/Services/ScheduledTasks/DataSources/Drives/Printers.xml; not decrypted | Cred |
| NWATCH-056 | Possible passwords in logon scripts | SYSVOL and NETLOGON: fixed patterns over scripts and configuration files → REVIEW; password masked, nothing tried out | Cred |
| NWATCH-057 | AS-REP roasting | LDAP: enabled users with DONT_REQ_PREAUTH (no AS-REQ) | Cred |
| NWATCH-058 | Weak password flags | LDAP userAccountControl: PASSWD_NOTREQD, ENCRYPTED_TEXT_PWD_ALLOWED, USE_DES_KEY_ONLY | Cred |
| NWATCH-059 | Possible passwords in description fields | LDAP (ldap3): description, info, comment searched in memory → REVIEW; only account and field are kept | Cred |
| NWATCH-060 | Windows computers without LAPS | LDAP (ldap3): expiry date of old and new LAPS; without it and with `userCertificate` (hybrid join) → review, may be in Entra ID | Cred |
| NWATCH-061 | Unused admin accounts, old admin passwords | LDAP: Tier-0 accounts as in NWATCH-050, lastLogonTimestamp > `admin_inactive_days`, pwdLastSet > `admin_password_max_age_days` | Cred |
| NWATCH-062 | Weak domain password policy | LDAP domain object: minPwdLength < `min_password_length`, reversible encryption | Cred |
| NWATCH-063 | No account lockout | LDAP domain object: lockoutThreshold 0 | Cred |

## Limits

- NWATCH-055/056: at most 5000 files, 2 MiB per file, 10 minutes. Encoded or composed passwords, compiled programs and scripts
  on other servers are not found; scripts on other servers are named in the note.

- UDP and service checks only run against hosts that answer in the discovery.
- `RESOLVED` for LDAP/AD CS checks requires the audit account to be allowed to read; bind errors → `ERROR`.
