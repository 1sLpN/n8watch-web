# n8watch-web – installation guide

This guide takes a fresh Kali Linux VM to a running n8watch-web: the hardened scanner, the worker and the web
console behind HTTPS with a sign-in page – "Sign in with Microsoft" (Entra ID), local accounts (password +
authenticator app), or both – reachable only from your admin network. Plan about half a day; most of it goes into the
server certificate and, if you use it, the Entra app.

| Part | Where | Runs as |
|---|---|---|
| Scanner (hardened n8watch core) | `/opt/n8watch`, config `/etc/n8watch`, results `/var/lib/n8watch` | root, only through the worker and timers |
| Worker (scan queue, import, archive) | `/opt/n8watch-web`, `/etc/n8watch-web/worker.yaml`, service `n8web-worker` | root, files as the web user |
| Console | `127.0.0.1:8088`, service `n8web-web` | web user |
| TLS + Entra session | Apache (with mod_auth_openidc for Entra ID) on port 443 | www-data |
| Local accounts | `accounts.json` next to the database (scrypt + TOTP) | web user |
| Database + audit log | `~<web-user>/.local/share/n8watch-web` | web user |

Everything comes from the distribution's packages, so `apt upgrade` keeps Apache, the sign-in module and PyJWT current.

**Which sign-in?** Entra ID if your users have Microsoft accounts (no extra passwords, MFA from your tenant); local
accounts if not, or for people outside the tenant; both side by side is fine. Skip step 4 if you use local accounts only.

**Which steps do I need?**

| Setup | Steps |
|---|---|
| Server with Entra ID (and optionally local accounts) | 1 – 7 |
| Server with local accounts only | 1, 2, 3, 5, 6, 7 – skip 4 |
| Try it out on one machine (local accounts, self-signed certificate, no firewall) | [Quick test install](#quick-test-install) |
| Scanner only, without the web console | `sudo ./setup.sh` → *Scanner only*, or by hand: [core/README.md](../core/README.md) |

**Guided instead of by hand:** `sudo ./setup.sh` in the release folder asks the questions and runs every step of this
guide for you (every set-up – also the scanner alone –, updates, local accounts, certificates, options, status); `sudo ./uninstall.sh` removes
everything again. The steps below are what it does – read them to know what happens, or to do it by hand.

Good to know before you start:
- `config/web.yaml` / `/etc/n8watch-web/web.yaml` is **not** written by hand – `deploy/install-sso.sh` creates it in step 6.
- The worker (step 3) must run before step 6: it creates the database folder the console needs. The first scan can wait.
- Commands that touch `/etc/n8watch-web/tls` use full paths: the folder is root-only, so `cd` into it fails without a root shell.

## Quick test install

One machine, local accounts with authenticator app, a self-signed certificate, browser on the same machine. Not for
production: no firewall, no CA certificate, the web user is your own account.

```bash
# 1. unpack and install core + worker (answers: see step 2; the schedule question: no)
mkdir -p ~/tools && unzip -q n8watch-web.zip -d ~/tools && cd ~/tools/n8watch-web
sudo deploy/install-core-worker.sh "$USER"

# 2. start the worker – it creates the database
sudo systemctl enable --now n8web-worker
systemctl is-active n8web-worker          # "active" – if it says "activating", see Troubleshooting

# 3. self-signed certificate for a test name (it must contain a dot)
sudo install -d -o root -g root -m 700 /etc/n8watch-web/tls
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout /etc/n8watch-web/tls/n8watch.key -out /etc/n8watch-web/tls/n8watch.cer \
  -subj "/CN=n8watch.test" -addext "subjectAltName=DNS:n8watch.test" -addext "extendedKeyUsage=serverAuth"
echo "127.0.0.1 n8watch.test" | sudo tee -a /etc/hosts

# 4. HTTPS + sign-in with local accounts only – this writes /etc/n8watch-web/web.yaml
sudo ./deploy/install-sso.sh --host n8watch.test --accounts --user "$USER"

# 5. your account (password twice, then scan the QR code and confirm with a code)
sudo -u "$USER" python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml user add "$USER" --role operator
```

Open `https://n8watch.test` and accept the certificate warning once (self-signed). Access by IP is refused on
purpose. The console stays empty until the first scan (step 3, "First full scan"), or start one on the Scans page.
The warning "<user> has administrator rights" is expected here – on a server use a service account.


## Placeholders

| Placeholder | Meaning | Example |
|---|---|---|
| `<host>` | DNS name of the scanner VM | `n8watch.corp.example` |
| `<web-user>` | Linux user that owns the database – recommended: a service account without sudo and login shell | `n8web` |
| `<admin-net>` | network allowed to reach SSH and HTTPS | `10.0.10.0/24` |
| `<domain>` | AD domain | `corp.example` |
| `<dc-ip>` / `<dc-fqdn>` | a domain controller | `10.0.20.10` / `dc01.corp.example` |
| `<tenant>` / `<client>` | Entra directory (tenant) ID / application (client) ID – only with Entra ID | GUIDs |

## Requirements

| What | Requirement |
|---|---|
| VM | Kali Linux (rolling), 2 vCPU, 4 GB RAM, 40 GB disk, static IP, DNS record for `<host>` |
| User | a normal Linux user with sudo (`<web-user>`), not root |
| Inbound | TCP 22 and 443 from `<admin-net>` only (network firewall and nftables) |
| Outbound | the package mirrors; the scan targets; with Entra ID also HTTPS to `login.microsoftonline.com`; with reports by e-mail the mail server (TCP 587 or 465) |
| Audit account | normal domain user without admin rights, only for n8watch (e.g. `svc-n8watch`) |
| Domain CA | root certificate of your AD CA as PEM (LDAPS and the server certificate) |
| Entra ID (optional) | permission to create app registrations and grant admin consent |
| Local accounts (optional) | an authenticator app per user (Microsoft/Google Authenticator, Aegis, 1Password …) |
| Certificate authority | a CA your clients trust that can issue a web server certificate for `<host>` |
| Release | `n8watch-web.zip` and `n8watch-web.zip.SHA256SUMS` (contains the hardened core in `core/`) |

Password and secret prompts in this guide are hidden; nothing secret appears in any output.

## Step 1: prepare the VM

1. Update and install the base packages:

   ```bash
   sudo apt update && sudo apt full-upgrade -y
   sudo apt install -y nftables apache2 python3-jwt unzip qrencode
   sudo apt install -y libapache2-mod-auth-openidc     # only for "Sign in with Microsoft"
   ```

2. Local firewall in `/etc/nftables.conf` (back it up first):

   ```
   #!/usr/sbin/nft -f
   flush ruleset
   table inet filter {
     chain input {
       type filter hook input priority filter; policy drop;
       ct state established,related accept
       ct state invalid drop
       iif "lo" accept
       ip saddr <admin-net> tcp dport { 22, 443 } accept
       ip saddr <admin-net> icmp type echo-request accept
       icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
       limit rate 10/minute burst 5 packets log prefix "nft-drop-in: " level info
     }
   }
   ```

   Ping is answered only from `<admin-net>`. Replies and ICMP errors for the scanner's own connections pass through
   `established,related`; keep that rule, scanning and path-MTU discovery need it.

3. Check and load it – from an SSH session out of `<admin-net>`, which stays open:

   ```bash
   sudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/nftables.conf && sudo systemctl enable nftables
   ```

4. Copy the release to the VM, verify and unpack:

   ```bash
   scp n8watch-web.zip n8watch-web.zip.SHA256SUMS <web-user>@<host>:~
   # on the VM:
   cd ~ && sha256sum -c --ignore-missing n8watch-web.zip.SHA256SUMS
   mkdir -p ~/tools && unzip -q ~/n8watch-web.zip -d ~/tools && cd ~/tools/n8watch-web
   ```

Apache is preinstalled on Kali but stays inactive until step 6; "apache2.service is not active, cannot reload"
during package installation is harmless.

## Step 2: install the scanner

One call installs the hardened core and then the worker; the core asks for everything it needs.

```bash
cd ~/tools/n8watch-web && sudo deploy/install-core-worker.sh <web-user>
```

| Question | Answer |
|---|---|
| Project name | title of the report |
| AD domain | `<domain>` |
| IP of a domain controller | `<dc-ip>` |
| Interface | the VM's network interface, usually `eth0` |
| Scope | all networks to audit, comma-separated |
| Exclusions | hosts/networks never to touch (telephony, tills, OT, fragile devices) |
| Time window | e.g. `00:30-05:30`, or empty for none; manual runs outside need `--force` |
| Outbound SMB test target | default `portquiz.net`, `-` turns the test off |
| Audit user + password | the audit account; the password goes to `/etc/n8watch/creds.env` (root 0600) |
| Schedule | answer no – set up in step 3 |

The core installs its tools root-owned under `/opt` and ends with its self-test.

### Harden the scope

The hardened core logs the audit account on only to hosts on an allowlist and talks LDAP only verified.
Exception: the MSSQL EPA check logs on to every SQL instance in the scan scope, also outside the allowlist, so that
unprotected instances are found. `mssql_epa.only_allowlist: true` in `scope.yaml` restricts it to the allowlist; the
other instances are then not checked.

1. Allowlist – one IP or network per line, root-owned:

   ```bash
   printf '<dc-ip>\n<server-net>\n' | sudo tee /etc/n8watch/auth-allowlist.txt >/dev/null
   sudo chmod 0644 /etc/n8watch/auth-allowlist.txt
   ```

2. Domain CA for LDAPS – export it on a domain-joined Windows machine (PowerShell), compare the thumbprint with what
   your PKI team publishes:

   ```powershell
   Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*<CA name>*" | Format-List Subject, Thumbprint, NotAfter
   Export-Certificate -Cert Cert:\LocalMachine\Root\<thumbprint> -Type CERT -FilePath C:\temp\domain-ca.cer
   ```

   On the VM, convert and test against the DC (expected: `Verify return code: 0 (ok)`):

   ```bash
   sudo openssl x509 -inform DER -in domain-ca.cer -out /etc/n8watch/domain-ca.pem && sudo chmod 0644 /etc/n8watch/domain-ca.pem
   openssl s_client -connect <dc-ip>:636 -CAfile /etc/n8watch/domain-ca.pem -verify_hostname <dc-fqdn> </dev/null 2>/dev/null | grep 'Verify return code'
   ```

3. In `/etc/n8watch/scope.yaml` under `ad:` (two spaces indent; back the file up first):

   ```yaml
     auth_scope_file: /etc/n8watch/auth-allowlist.txt
     auth_members_only: true
     ldaps_ca: /etc/n8watch/domain-ca.pem
     dc_name: <dc-fqdn>
   ```

   If the scanner sits in a server network, also set `segment_type: server` under `scan:`; otherwise NWATCH-034
   (client isolation) stays "manual".

### Check

Always call the core with `python3 -I` – started any other way it warns that Python is not isolated.

```bash
sudo python3 -I /opt/n8watch/scripts/n8watch.py --config /etc/n8watch/scope.yaml check-creds
sudo python3 -I /opt/n8watch/scripts/n8watch.py --config /etc/n8watch/scope.yaml preflight
```

`check-creds` makes exactly one test logon at the DC. If it fails, a scan logs on nowhere else (lockout protection).
`preflight` must finish without `[-]` lines.

## Step 3: start the worker, first scan, schedule

Start the worker in any case – step 6 needs it. The first scan and the schedule can also come later.

`install-core-worker.sh` has already put the worker into `/opt/n8watch-web` and created its unit. The worker creates the database
as `<web-user>` and imports every new run automatically.

```bash
sudo systemctl enable --now n8web-worker
systemctl is-active n8web-worker
journalctl -u n8web-worker -n 20 --no-pager
systemctl show n8web-worker -p NRestarts
```

Expected: `active`, a heartbeat in the journal, no `[-]` line, `NRestarts=0`.

First full scan so the console has data (about an hour for ~300 hosts):

```bash
sudo python3 -I /opt/n8watch/scripts/n8watch.py --config /etc/n8watch/scope.yaml run --profile full --force
```

### Schedule

Most clients are switched on during office hours, so scheduled scans on weekdays during the day see the most hosts.
The times live in `/etc/n8watch/scope.yaml` under `schedule:` (systemd OnCalendar syntax):

```yaml
schedule:
  discovery: "Mon..Fri *-*-* 10:30:00"   # host discovery, light
  full:      "Wed *-*-* 10:00:00"        # all checks
  report:    "Thu *-*-* 07:00:00"        # weekly HTML report, does not scan
  windows: []                            # empty = no time window for manual runs
```

```bash
sudo python3 -I /opt/n8watch/scripts/n8watch.py --config /etc/n8watch/scope.yaml preflight
sudo python3 -I /opt/n8watch/scripts/n8watch.py --config /etc/n8watch/scope.yaml install-schedule
systemctl list-timers 'n8watch*' --no-pager
```

Expected: three timers. Scans requested in the console start right away regardless of the time window. A scanner
running during the day is more visible to IPS and SIEM – register its IP there as a known scanner.

## Step 4: register the Entra app (only for "Sign in with Microsoft")

1. **App:** Entra admin center → Identity → Applications → App registrations → New registration. Name `n8watch`,
   accounts in this organizational directory only, platform **Web**, redirect URI `https://<host>/oauth2/callback`.
2. **Second redirect URI:** Authentication → Web → add `https://<host>/` (return after sign-out).
3. **App roles** (allowed member types: users/groups):

   | Display name | Value | May |
   |---|---|---|
   | Viewer | `n8watch.viewer` | read everything |
   | Analyst | `n8watch.analyst` | also marks (reviewed, accepted risk) |
   | Operator | `n8watch.operator` | also start scans and retire devices |

4. **API permissions:** Microsoft Graph, delegated: `openid`, `email`, `profile` (plus the default `User.Read`), then
   grant admin consent. `offline_access` is not needed.
5. **Client secret:** Certificates & secrets → New client secret, 12 or 24 months. Copy the **value** (not the secret
   ID) to your password manager at once – it is shown only once – and put the expiry date in your calendar.
6. **Enforce assignment:** Enterprise applications → `n8watch` → Properties → Assignment required = Yes; under Users and
   groups assign each person exactly one role.
7. **Note the IDs:** app overview → Application (client) ID = `<client>`, Directory (tenant) ID = `<tenant>`.

## Step 5: server certificate

The private key is created on the VM and never leaves it; the CA only sees the request.

```bash
T=/etc/n8watch-web/tls
sudo install -d -o root -g root -m 700 $T
sudo openssl req -new -newkey rsa:2048 -nodes -keyout $T/n8watch.key -out $T/n8watch.csr \
  -subj "/CN=<host>" \
  -addext "subjectAltName=DNS:<host>" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"
sudo chmod 600 $T/n8watch.key && sudo cat $T/n8watch.csr
```

The folder is root-only – work with full paths (as above), not `cd`.

Have your CA issue a web server certificate from `n8watch.csr`. With Active Directory Certificate Services, on the CA
in an admin prompt – the template by its **internal** name, not the display name:

```
certreq -submit -attrib "CertificateTemplate:<template>" C:\tmp\n8watch.csr C:\tmp\n8watch.cer
```

Put the result at `/etc/n8watch-web/tls/n8watch.cer` (PEM or DER) and check subject, issuer, expiry and SAN:

```bash
sudo openssl x509 -in /etc/n8watch-web/tls/n8watch.cer -noout -subject -issuer -enddate -ext subjectAltName 2>/dev/null \
  || sudo openssl x509 -inform DER -in /etc/n8watch-web/tls/n8watch.cer -noout -subject -issuer -enddate -ext subjectAltName
```

`install-sso.sh` checks that key and certificate belong together and warns 30 days before expiry.

## Step 6: HTTPS and sign-in

This step writes `/etc/n8watch-web/web.yaml`, the console service and the Apache site. Needs: the worker running (step 3) and `n8watch.key` + `n8watch.cer` in `/etc/n8watch-web/tls` (step 5).

```bash
cd ~/tools/n8watch-web
# Microsoft Entra ID and local accounts:
sudo ./deploy/install-sso.sh --host <host> --tenant <tenant> --client <client> --accounts --user <web-user>
# only Entra ID:       leave out --accounts
# only local accounts: leave out --tenant and --client
```

With Entra ID it asks once, hidden, for the client secret – paste the **value**.

| Section | What happens |
|---|---|
| 1/7 Prerequisites | worker, database folder, packages; port 443 free |
| 2/7 Server certificate | `n8watch.cer` → `n8watch.pem`, matches the key, SAN = `<host>`, expiry warning |
| 3/7 Secrets | with Entra ID: `/etc/n8watch-web/sso/oidc-secrets.conf`, root 0600 (client secret + random session key) |
| 4/7 Console | `/etc/n8watch-web/web.yaml`: `auth: signin`, which sign-ins, tenant/client, allowed host name |
| 5/7 Service | `n8web-web` (hardened unit, runs as `<web-user>`) |
| 6/7 Apache | modules, default site off, site `n8watch`, `configtest`, restart |
| 7/7 Notes | firewall, outbound, redirect URIs, how to add local accounts |

Expected at the end: `n8web-web active`, `Syntax OK`, `apache2 active`.

### Local accounts

Created only on the server, as `<web-user>`; nobody can register in the web.

```bash
sudo -u <web-user> python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml user add <name> --role operator
```

It asks for the password twice (at least 14 characters), shows a QR code (with `qrencode`) and the key for the
authenticator app, and saves the account only after a correct code from the app. Every sign-in needs password **and**
the current 6-digit code, in two steps: user and password first, then the code. The first step never tells
whether the password was right.

| Command | Does |
|---|---|
| `user list` | accounts, role, open sessions, failed attempts, locked |
| `user role <name> --role analyst` | change the role (applies to running sessions at once) |
| `user add <name>` (existing) | new password and new authenticator, ends its sessions |
| `user unlock <name>` | lift the 15-minute lock after 5 failed attempts |
| `user remove <name>` | delete the account and end its sessions |

### Quick test on the VM

```bash
sudo curl -s --cacert /etc/n8watch/domain-ca.pem -o /dev/null -w '%{http_code} %{redirect_url}\n' https://<host>/
curl -s -o /dev/null -w '%{http_code}\n' https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys   # with Entra ID
```

Expected: `303 https://<host>/login` (the sign-in page) and, with Entra ID, `200`. The CA file is root-only, hence
`sudo`.

### Service account for the console

The console and the database belong to the web user (`--user`). Use a service account for it – no sudo, no login
shell – so a weakness in the console never leads to administrator rights. `install-sso.sh` warns if the account
has sudo rights.

- New installation: `sudo useradd --system --user-group --create-home --home-dir /var/lib/n8web --shell /usr/sbin/nologin n8web`,
  then `install-worker.sh n8web` and `install-sso.sh … --user n8web`.
- Existing installation with a personal account: `sudo deploy/migrate-service-account.sh --from <current user>`.
  It creates `n8web`, stops console and worker, copies the database folder (the old one stays), points
  `worker.yaml` at the copy and prints the two installer calls to run next.

Local accounts are then managed with `sudo -u n8web python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml user …`.

### Audit trail to the SIEM

Every audit entry (sign-in, marks, scans, removed devices …) is written as one JSON line to
`~<web-user>/.local/share/n8watch-web/audit.jsonl` (`audit_log` in `web.yaml`); the core writes one line per run start and
end to `/var/log/n8watch/n8watch.log`. Both files can be read into your SIEM by its agent (format JSON).

Alternatively console, worker and core send the same entries as syslog themselves: `<PRI>time host n8watch-web[pid]: {JSON}`.
Users appear with their stable ID (`entra:<tenant>/<object id>`, `local:<name>`), the display name is a field of its
own. While the SIEM is not reachable the entries wait in a local queue (owner-only) and go out in order once it
answers; the Audit page and `/healthz` show a failing forwarder, the worker writes it to its journal.

1. In `web.yaml` and `worker.yaml`: `siem: {host: <siem-host>, port: 514, transport: tcp}`; in the n8watch config the
   same `siem:` block for the run events. With TLS: `transport: tls`, `port: 6514`, `ca: <CA of the receiver's
   certificate>` – the host name is verified.
2. On the SIEM: accept syslog over TCP from the scanner VM only, and read the part after `program[pid]: ` as JSON.
3. Firewall: TCP 514 (or 6514) from the scanner VM to the SIEM. Check: the Audit page shows "NOT VERIFIED" until the
   first entry has been delivered, then "forwarding ok" (trigger one, e.g. sign out and in again).

### Mail setup

Optional. The worker sends one report per week and scan profile, either through **Microsoft 365** or through any mail
server by **SMTP**. `sudo ./setup.sh` → *Optional setup* → *mail setup* asks for everything, sends a test e-mail and can
repeat the test later. By hand, the settings go into `/etc/n8watch-web/worker.yaml` (only there).

| | Microsoft 365 | SMTP |
|---|---|---|
| Sign-in | app registration with a certificate, no password | user name and password, or none |
| Firewall | TCP 443 to `login.microsoftonline.com` and `graph.microsoft.com` | TCP 587 or 465 to the mail server |
| May send as | one mailbox, limited in Exchange Online | what the mail server allows |

#### Microsoft 365

The setup creates the certificate; the private key stays on the scanner. It prints the commands below with your values.

1. **App:** Entra admin center → *App registrations* → *New registration*, for example "n8watch mail", this organization
   only, no redirect URI. Use an app of its own, not the one for the sign-in at the console.
2. **Certificate:** in this app *Certificates & secrets* → *Certificates* → upload `n8watch-mail.cer` (the public part that
   the setup shows).
3. **No API permission.** `Mail.Send` in Entra ID would let the app send as every mailbox, and the limit in step 4 would have
   no effect because the two grants add up. n8watch refuses to send when it finds this permission.
4. **Exchange Online PowerShell**, as Exchange administrator. `<object id>` is the one under *Enterprise applications*, not the
   one of the app registration:

   ```powershell
   Connect-ExchangeOnline
   New-Mailbox -Shared -Name "n8watch" -PrimarySmtpAddress "n8watch@corp.example"   # only if it does not exist yet
   $mb = Get-Mailbox "n8watch@corp.example"
   New-ServicePrincipal -AppId "<client id>" -ObjectId "<object id>" -DisplayName "n8watch mail"
   New-ManagementScope -Name "n8watch mail" -RecipientRestrictionFilter "ExternalDirectoryObjectId -eq '$($mb.ExternalDirectoryObjectId)'"
   New-ManagementRoleAssignment -Name "n8watch mail" -App "<object id>" -Role "Application Mail.Send" -CustomResourceScope "n8watch mail"
   Test-ServicePrincipalAuthorization -Identity "<object id>" -Resource "n8watch@corp.example" | Format-Table    # InScope: True
   Test-ServicePrincipalAuthorization -Identity "<object id>" -Resource "someone@corp.example" | Format-Table    # InScope: False
   ```

5. **Test:** *mail setup* → *send a test e-mail*. It signs in, looks for the permission from step 3, sends one e-mail and tries
   to send as a second mailbox, which must fail. A new role can take up to 2 hours to work
   ([Microsoft: RBAC for applications](https://learn.microsoft.com/exchange/permissions-exo/application-rbac)).

```yaml
mail:
  via: microsoft365
  tenant: 00000000-0000-0000-0000-000000000000
  client: 00000000-0000-0000-0000-000000000000
  certificate: /etc/n8watch-web/mail-m365.cer
  key: /etc/n8watch-web/mail-m365.key        # root:root, 0600
  from: n8watch@corp.example
  allowed_domains: [corp.example]            # reports go only to addresses in these domains
  console_url: https://n8watch.corp.example  # for the link in the e-mail
```

The certificate is valid for two years. The page *Scan profiles* warns 30 days before the end; *mail setup* → *enter new
settings* creates the next one, and the old one stays in use until you have entered everything. No copy of the e-mails is
kept in the mailbox. A report with an attachment can be about 4 MB large. Only the worldwide Microsoft cloud is supported, and
there is no proxy setting.

#### SMTP

```yaml
mail:
  host: mail.corp.example
  port: 587
  security: starttls                         # starttls | tls (port 465) – there is no unencrypted mode
  # ca: /etc/n8watch-web/mail-ca.pem         # if the server's certificate comes from your own CA
  from: n8watch@corp.example
  # user: n8watch                            # only if the mail server needs a sign-in
  # password_file: /etc/n8watch-web/mail-password   # root:root, 0600
  allowed_domains: [corp.example]
  console_url: https://n8watch.corp.example
```

On the mail server: allow this sender from the scanner's address, for these domains only.

#### Afterwards

1. By hand only: `sudo systemctl restart n8web-worker` while no scan is running. Wrong settings are named in its journal and on
   the page *Scan profiles*. Test: `sudo python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/worker.yaml mail --to
   you@corp.example` (Microsoft 365: also `--other someone@corp.example`).
2. In the console: *Scans → Scan profiles* → a profile → *Report by e-mail* → recipients, how often, then
   *Save and send test e-mail* (to one address or all recipients). The result appears there within a minute and in the audit log.

To switch it off for the whole installation, use the same menu or set `mail: {}`.

### Hardening at a glance

- Worker: runs as root, but only with the capabilities scans need (raw sockets, binding low ports, handing
  files over, stopping its own scans) and a system-call filter; every scan runs in its own systemd scope, so a
  cancel or timeout stops every process it started.
- Console: no capabilities, no privileged system calls, no executable writable memory, sees only its own processes.
- Apache: modules that are not needed (directory listings, server-status, compression, Basic auth …) are disabled;
  if another site on the VM needs one, the installer turns it back on and says so.
- Sign-in: limits per name, per client and overall at the password step; CSRF token bound to the session.

## Step 7: acceptance

- [ ] `https://<host>` from an admin workstation shows the sign-in page without a certificate warning.
- [ ] "Sign in with Microsoft" leads through the Microsoft sign-in into the console (with Entra ID).
- [ ] A local account gets in only with password **and** current code; a code used once is refused the second time.
- [ ] Five wrong attempts lock the local account; `user unlock` lifts the lock.
- [ ] Top right shows `<name> · <role> · sign out`.
- [ ] "sign out" ends the session (for Microsoft users through the Microsoft sign-out); the next visit shows the
      sign-in page again.
- [ ] A Microsoft account without a role assignment does not get in (Entra refuses, or Apache answers 401).
- [ ] A viewer can read but neither mark nor start scans (403).
- [ ] A mark or a scan shows up under **Audit** with the Entra name or `local:<name>`; sign-ins and failed
      sign-ins of local accounts are there too.
- [ ] Port 443 is not reachable from outside `<admin-net>`.
- [ ] `https://<IP of the VM>/` answers 403 (only the right host name is served).
- [ ] `systemctl is-active n8web-worker n8web-web apache2 nftables` shows `active` four times, also after a reboot.
- [ ] `sudo systemctl start --wait n8watch-discovery.service` ends with `Result=success`
      (`systemctl show n8watch-discovery.service -p Result --value`).

For audit evidence, keep the JSON results of the security and integration tests:

```bash
sudo python3 -I /opt/n8watch/tests/security_test.py --tester independent --json /root/security-results.json
sudo python3 -I /opt/n8watch/tests/integration_test.py --target <allowlisted host> --dc <dc-ip> \
  --outside <host in scope but not on the allowlist> --excluded <excluded IP> --sql <SQL host on the allowlist> \
  --systemd --tester independent --json /root/it-results.json
cd ~/tools/n8watch-web && sudo python3 -I -B tests/security_test.py --n8watch /opt/n8watch
```

## Updates

**Packages:** `sudo apt update && sudo apt full-upgrade`, then `sudo systemctl restart apache2 n8web-web`.

**New n8watch-web release** (configuration, results and database stay as they are). The guided way is in the
[README](../README.md#updating); by hand: wait until no scan is running and take a snapshot of the VM, because the rollback below
restores only the program folders and not the database, which a new version may have changed. Without access to GitHub from the
scanner, copy the two files to the home folder and leave out the `curl` lines.

```bash
cd ~
curl -fLO https://github.com/1sLpN/n8watch-web/releases/latest/download/n8watch-web.zip
curl -fLO https://github.com/1sLpN/n8watch-web/releases/latest/download/n8watch-web.zip.SHA256SUMS
sha256sum -c --ignore-missing n8watch-web.zip.SHA256SUMS      # must print: n8watch-web.zip: OK
sudo rm -rf ~/tools/n8watch-web && unzip -q ~/n8watch-web.zip -d ~/tools && cd ~/tools/n8watch-web

# core: back up, copy, tighten rights (do not re-run install-core-worker.sh – it asks all configuration questions again)
sudo cp -a /opt/n8watch /opt/n8watch.bak-$(date +%Y%m%d-%H%M)
sudo cp -r core/. /opt/n8watch/
sudo chown -R root:root /opt/n8watch && sudo chmod -R go-w /opt/n8watch

# worker and console (install-worker.sh backs up /opt/n8watch-web itself)
sudo ./deploy/install-worker.sh <web-user> && sudo systemctl restart n8web-worker n8web-web
```

`chmod -R go-w` is required: files unpacked as a normal user are group-writable, and the strict path check would
then rightly stop the timers and the worker. If `deploy/sso/` changed, run `install-sso.sh` again with the same
parameters; it does not ask for the secret again.

**Rollback** (program folders only; for the database return to the VM snapshot): stop the services, put the backup back, start again:

```bash
sudo systemctl stop n8web-worker n8web-web
sudo rsync -a --delete /opt/n8watch.bak-<date>/ /opt/n8watch/
sudo rsync -a --delete /opt/n8watch-web.bak-<date>/ /opt/n8watch-web/
sudo systemctl start n8web-worker n8web-web
```

**Local account forgotten password or lost phone:** `user add <name>` again (new password and authenticator).

**Renew the client secret:** create a new one in Entra before expiry, then
`sudo ./deploy/install-sso.sh --host <host> --tenant <tenant> --client <client> --user <web-user> --new-secret`;
delete the old secret in Entra once sign-in works.

**Renew the server certificate:** repeat step 5 with a new key, then run `install-sso.sh` again.

**Change the sign-in methods:** run `install-sso.sh` again with the options you want now.

**Remove the sign-in:** `sudo a2dissite n8watch && sudo systemctl disable --now apache2 n8web-web`. The console is then
only reachable through an SSH tunnel (`ssh -L 8088:127.0.0.1:8088 <web-user>@<host>`, `./n8web.py serve` with
`auth: local`). Delete the app registration in Entra; database and runs stay.

## Running the console by hand

Without the wizard – for development or a lab machine. Needs the core installed from `core/` (`sudo ./setup.sh` →
*Scanner only*, or `sudo deploy/install-core-worker.sh` – `/opt/n8watch`) with its runs folder
(`<output_dir>/runs`, root-only), and Python 3 with FastAPI, Uvicorn, Jinja2 and PyYAML:

```bash
sudo apt install python3-fastapi python3-uvicorn python3-jinja2 python3-yaml python3-httpx

cd ~/tools/n8watch-web
cp config/web.example.yaml config/web.yaml     # optional – the defaults fit a standard n8watch install

sudo ./n8web.py import        # runs are root-only; the database is handed to your user afterwards
./n8web.py serve              # http://127.0.0.1:8088 – as your normal user, never as root
./n8web.py status
./n8web.py backup ~/n8web-backup.db
sudo ./n8web.py archive       # write the HTML archive now
```

- **Import** is idempotent. Unchanged runs are skipped (SHA-256). A changed `result.json` replaces the old rows, for
  example after `n8watch report --run all --reevaluate`. Use `--force` to re-import everything.
- **Remote access:** `serve` only binds to loopback. Put Apache with HTTPS and the sign-in in front
  (`deploy/install-sso.sh`, step 6) or use an SSH tunnel (`ssh -L 8088:127.0.0.1:8088 <web-user>@<host>`).

## Troubleshooting

Logs: `sudo tail -20 /var/log/apache2/error.log` (sign-in) and
`journalctl -u n8web-web -u n8web-worker -n 30 --no-pager` (console, worker).

| Symptom | Cause | Fix |
|---|---|---|
| `[!] … Python not started with -I` | core called directly | `sudo python3 -I /opt/n8watch/scripts/n8watch.py …` |
| `rm: … __pycache__ … Permission denied` when unpacking | a test was once run with sudo inside the folder | `sudo rm -rf ~/tools/n8watch-web`, unpack again; run tests with `python3 -B` |
| Entra AADSTS50011 | redirect URI missing or different | add exactly `https://<host>/oauth2/callback` (platform Web) |
| `invalid_client` in the Apache log | secret ID entered instead of the value, or the secret expired | new secret, `install-sso.sh … --new-secret` |
| Entra AADSTS50105 | user has no role | assign a role in the enterprise application |
| 401 after a successful Microsoft sign-in | token without an n8watch role | assign a role, sign out, sign in again |
| Certificate warning in the browser | access by IP or another name, or the CA is unknown to the client | use `https://<host>` only; clients must trust the CA |
| Page not reachable | 443 not open in nftables or the network firewall | `sudo nft list chain inet filter input`, check the firewall rule |
| `curl: option --cacert: is badly used here` | CA file under `/etc/n8watch` is root-only | run with `sudo` |
| `systemctl is-active n8web-worker` says `activating` for minutes | the worker exits and systemd restarts it every 30 s | `journalctl -u n8web-worker -n 30 --no-pager` – the last `[-]` line names the reason |
| `cd: Permission denied` for `/etc/n8watch-web/tls`, key or certificate land in the current folder | the folder is root-only | use full paths as in step 5; delete the stray `n8watch.key`/`n8watch.cer` in the current folder |
| `[-] config not found: /etc/n8watch-web/web.yaml` | step 6 (`install-sso.sh`) has not run yet | run step 6 – it writes the file |
| Worker does not start, `seteuid` EPERM | old unit with `User=root` + `NoNewPrivileges` | use the unit from the current `install-worker.sh` (no `User=` line) |
| Local sign-in "Sign-in failed." although password and code are right | phone clock off by more than 30 s, account locked, or the code was already used | set the phone clock to automatic, wait for the next code; `user list` shows LOCKED → `user unlock <name>` |
| `run as the owner of the database` from `user add` | started as root or another user | `sudo -u <web-user> python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml user …` |
| "port 443 is used by: nginx" | nginx from an earlier attempt | `sudo systemctl disable --now nginx` (the package can stay) |
| Scan aborts with "Operation not permitted" right after the update | a tool needs a capability or system call the worker unit does not allow | `journalctl -u n8web-worker -n 50`; report it – as a stopgap comment out `SystemCallFilter=` / `CapabilityBoundingSet=` in `/etc/systemd/system/n8web-worker.service`, `sudo systemctl daemon-reload && sudo systemctl restart n8web-worker` |
| "Too many sign-in attempts" | more than 10 attempts per name or 30 per client within 15 minutes | wait 15 minutes, or restart the console (`sudo systemctl restart n8web-web`) |
| timers or worker "refuse to start" | code or config writable by others, Python without `-I` | `sudo chown -R root:root /opt/n8watch && sudo chmod -R go-w /opt/n8watch`; the journal names the file |
