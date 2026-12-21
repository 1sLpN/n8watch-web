# Validation on Kali Linux

Goal: prove that the checks detect correctly and do not report a false "No finding". External
results only serve once as a cross-check for the detection – they do not appear in the report. Do this once before going live and after every `apt upgrade` of nmap/netexec/certipy.

## Stage 1 – offline self-test (5 min.)

```bash
cd /opt/n8watch && python3 tests/selftest.py --html /tmp/selftest.html
```
Expected: all lines `[ok ]`, "PASSED". Open `/tmp/selftest.html` in a browser and check the rendering.

## Stage 1b – install RelayInformer (for MSSQL EPA)

Pinned to a tested version:
```bash
sudo apt install -y pipx && pipx install uv
sudo git clone https://github.com/zyn3rgy/RelayInformer /opt/RelayInformer
cd /opt/RelayInformer && sudo git checkout 9a33cfdcbaf2f25b80e53fecf37ce221ffca641d
cd Python && sudo ~/.local/bin/uv sync      # creates .venv, the tool calls .venv/bin/relayinformer directly
```
What RelayInformer does per instance (source reviewed): TDS prelogin, then up to three Windows logons of the
audit account – one normal, two with deliberately wrong or missing channel binding (with TLS) or
service binding values (without TLS). Required/Allowed/Off follows from the error messages ("untrusted domain").
No relay, no database permissions needed. The SQL servers log failed logons with a random
host/program name – plan for that in the SIEM.

## Stage 2 – preflight

```bash
sudo ./scripts/n8watch.py preflight
```
Fix all `[-]`. `[!]` means: the related check will show "Not checked" later.
Note the NetExec version – the LDAP banner fields `signing`/`channel binding` only exist in newer versions.

## Stage 2b – single tests

Run every step once on its own against a known system, see `references/single-tests.md`.

## Stage 3 – trial run on one network

Copy of the configuration with only one /24 (e.g. 10.70.0.0/24 with DCs):
```bash
sudo cp /etc/n8watch/scope.yaml /etc/n8watch/scope-test.yaml   # cut include down to one network
sudo ./scripts/n8watch.py --config /etc/n8watch/scope-test.yaml run --profile full --force
```
Check:
- `run.log`: no `program not found`, no timeouts.
- `raw/nxc_smb_banner.txt`, `raw/nxc_ldap_banner.txt`: are lines recognised? Compare with
  `result.json → nxc.smb` (same number of hosts?). If not: the output format has changed →
  copy the file to `tests/fixtures/`, adjust the regex in `collectors.py`, extend the self-test.
- Open `runs/<run>/report.html`.

## Stage 4 – check the detection (once, with existing host lists as a cross-check)

Complete run over all networks in scope, then spot-check the detection against known results.
If host lists from an earlier penetration test or your own checks exist (one IP per line), compare host by host:

```bash
L=<folder-with-host-lists>
./scripts/n8watch.py compare --finding NWATCH-015 --list $L/telnet.txt
./scripts/n8watch.py compare --finding NWATCH-016 --list $L/snmp-community.txt
./scripts/n8watch.py compare --finding NWATCH-018 --list $L/smb-anonymous.txt
```
Assessment:
- **reference only**: check individually (`nmap -Pn -p <port> <ip>`). Fixed in the meantime → ok.
  Still open but not detected → detection gap (discovery misses the host? firewall towards the scanner?).
- **tool only**: new finding or false positive – confirm with a single command.

Acceptance criterion: every difference is explained (fixed / scanner view / parser error fixed).

## Stage 4b – check MSSQL EPA against known servers

1. Check the instance list of the run (`runs/<run>/result.json → mssql_epa.targets`, report → MSSQL):
   are all known SQL servers included, also named instances on dynamic ports?
   SPN targets outside the scope are listed but not tested.
2. For a server where EPA is set to "Required" and "Force Encryption" to "Yes" in
   SQL Server Configuration Manager, but the tool reports
   "Off": known false negative → add it to `mssql_epa.verified` with date and reason.
3. After the first run check the audit account's `badPwdCount` (`Get-ADUser svc-n8watch -Properties badPwdCount`).
   The deliberately tampered logons fail at the SQL Server, not at the DC – the counter should not increase.

## Stage 5 – negative test against a false "No finding"

- Add an unused network to `scope-test.yaml` (e.g. 10.99.99.0/24, check beforehand that it is not
  used internally) → the run must abort with "No active hosts", without findings.
- Rename `creds.env` temporarily → AD checks must show "Not checked", not "No finding".

## Stage 6 – schedule

```bash
sudo ./scripts/n8watch.py install-schedule
sudo systemctl start n8watch-discovery.service     # once manually (mind the time window)
journalctl -u n8watch-discovery -n 50
systemctl list-timers 'n8watch-*'
```

## Stage 7 – SIEM cross-check

During the trial run check in the SIEM: are the Kali host's scans visible and correctly
marked as an audit source? Logons of the audit account only within the time window?

## RelayInformer and German SQL Server installations
German SQL Server installations report 18456 as "Fehler bei der Anmeldung für den Benutzer "…"".
RelayInformer only recognises the English texts ("Login failed for user") and treats the answer as "other"
→ "Prereq check failed", although the logon itself was valid.
Fix: `scripts/patch-relayinformer.sh <RelayInformer/Python>` adds the German texts to
`relayinformer/informers/MssqlInformer.py` ("Fehler bei der Anmeldung für den Benutzer" → login_failed, "…vertrauensw…" → untrusted_domain).
install.sh applies the patch automatically. Cross-check still via the registry (ExtendedProtection 0/1/2, ForceEncryption).
The German text for 18452 is "Anmeldefehler. Die Anmeldung stammt aus einer nicht vertrauenswürdigen Domäne und kann mit
der integrierten Authentifizierung nicht verwendet werden." – the patch applies, result "EPA setting - Required".
