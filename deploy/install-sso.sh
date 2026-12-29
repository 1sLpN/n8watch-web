#!/usr/bin/env bash
# n8watch-web – HTTPS and sign-in in front of the console: Apache (TLS) + a sign-in page with
#   "Sign in with Microsoft" (Entra ID through mod_auth_openidc)   – with --tenant and --client
#   local accounts (password + authenticator app)                  – with --accounts
# one or both. Everything from the distribution's packages, so `apt upgrade` keeps it current.
#
#   sudo deploy/install-sso.sh --host n8watch.corp.example [--tenant <GUID> --client <GUID>] [--accounts]
#                              [--user <web-user>] [--new-secret]
#
# Needs: the worker installed (deploy/install-worker.sh), packages apache2 + python3-jwt (+ libapache2-mod-auth-openidc
#        for Entra ID), /etc/n8watch-web/tls/n8watch.key + n8watch.cer (server certificate for --host from your CA).
# With Entra ID it asks once for the client secret (hidden input); --new-secret replaces it (after a rotation).
# Local accounts: n8web.py user add <name> --role viewer|analyst|operator (as the web user) afterwards.
# Changes no firewall – prints what to open.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "[-] run with sudo"; exit 1; }
HOST="" TENANT="" CLIENT="" WUSER="${SUDO_USER:-}" NEWSECRET=0 ACCOUNTS=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --host) HOST=$2; shift 2 ;; --tenant) TENANT=$2; shift 2 ;; --client) CLIENT=$2; shift 2 ;;
    --user) WUSER=$2; shift 2 ;; --new-secret) NEWSECRET=1; shift ;; --accounts) ACCOUNTS=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;; *) echo "[-] unknown option $1"; exit 2 ;;
  esac
done
GUID='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
[[ $HOST =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$ ]] || { echo "[-] --host must be the FQDN, e.g. scanner.corp.example"; exit 2; }
ENTRA=0
if [[ -n $TENANT || -n $CLIENT ]]; then
  [[ $TENANT =~ $GUID && $CLIENT =~ $GUID ]] || { echo "[-] --tenant and --client must both be the GUIDs of the app registration"; exit 2; }
  ENTRA=1
fi
(( ENTRA || ACCOUNTS )) || { echo "[-] choose a sign-in: --tenant/--client (Microsoft Entra ID) and/or --accounts (local accounts)"; exit 2; }
[[ -n $WUSER && $WUSER != root ]] && id "$WUSER" >/dev/null || { echo "[-] --user <web-user> (the owner of the database, not root)"; exit 2; }
HOST=${HOST,,} TENANT=${TENANT,,} CLIENT=${CLIENT,,}
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/sso"
UHOME=$(getent passwd "$WUSER" | cut -d: -f6)
# AP-06: the console account should be a service account – no sudo, no login shell (see docs/INSTALL.md)
ADMG=$(id -nG "$WUSER" | tr ' ' '\n' | grep -xE 'sudo|wheel|admin|adm|root' | tr '\n' ' ' || true)
if [[ -n $ADMG ]] || sudo -l -U "$WUSER" 2>/dev/null | grep -q '(ALL'; then
  echo "    [!] $WUSER has administrator rights (${ADMG:-sudo rules}) – recommended: a service account without sudo"
  echo "        (docs/INSTALL.md, \"Service account for the console\"); the setup continues"
fi
DBDIR="$UHOME/.local/share/n8watch-web"
TLS=/etc/n8watch-web/tls SSO=/etc/n8watch-web/sso
SITE=/etc/apache2/sites-available/n8watch.conf

echo "── 1/7 Prerequisites"
[[ -f /opt/n8watch-web/n8web.py && -f /etc/systemd/system/n8web-worker.service ]] || { echo "[-] worker missing – run deploy/install-worker.sh first"; exit 1; }
[[ -d $DBDIR ]] || { echo "[-] $DBDIR missing – run deploy/install-worker.sh $WUSER first"; exit 1; }
miss=()
command -v apache2ctl >/dev/null || miss+=(apache2)
(( ENTRA )) && [[ ! -f /usr/lib/apache2/modules/mod_auth_openidc.so ]] && miss+=(libapache2-mod-auth-openidc)
python3 -I -c 'import jwt, cryptography' 2>/dev/null || miss+=(python3-jwt)
if (( ${#miss[@]} )); then echo "[-] missing: ${miss[*]} – sudo apt install ${miss[*]}"; exit 1; fi
if systemctl is-active --quiet nginx 2>/dev/null; then
  echo "[-] nginx is running and would hold port 443 – sudo systemctl disable --now nginx (the package can stay)"; exit 1
fi
for p in 443; do
  holder=$(ss -Hltnp "sport = :$p" 2>/dev/null | grep -o 'users:(("[^"]*' | cut -d'"' -f2 | sort -u | tr '\n' ' ' || true)
  [[ -z $holder || $holder == "apache2 " ]] || { echo "[-] port $p is used by: $holder"; exit 1; }
done
echo "[+] $(apache2ctl -v 2>/dev/null | head -1 | sed 's/^Server version: //')$( (( ENTRA )) && echo ", mod_auth_openidc $(dpkg-query -W -f='${Version}' libapache2-mod-auth-openidc 2>/dev/null)"), python3-jwt"
echo "    sign-in: $( (( ENTRA )) && echo -n "Microsoft Entra ID " )$( (( ACCOUNTS )) && echo -n "local accounts" )"

echo "── 2/7 Server certificate"
[[ -f $TLS/n8watch.key && -f $TLS/n8watch.cer ]] || { echo "[-] $TLS/n8watch.key and n8watch.cer needed (see the technical documentation)"; exit 1; }
F=PEM; openssl x509 -in $TLS/n8watch.cer -noout 2>/dev/null || F=DER
openssl x509 -inform $F -in $TLS/n8watch.cer -out $TLS/n8watch.pem
[[ $(openssl x509 -in $TLS/n8watch.pem -noout -pubkey | sha256sum) == $(openssl pkey -in $TLS/n8watch.key -pubout | sha256sum) ]] \
  || { echo "[-] certificate and key do not belong together"; exit 1; }
openssl x509 -in $TLS/n8watch.pem -noout -ext subjectAltName | grep -qi "DNS:$HOST\b" || { echo "[-] certificate is not for $HOST"; exit 1; }
openssl x509 -in $TLS/n8watch.pem -noout -checkend 2592000 >/dev/null || echo "[!] certificate expires within 30 days"
chown root:root $TLS $TLS/n8watch.key $TLS/n8watch.pem && chmod 700 $TLS && chmod 600 $TLS/n8watch.key && chmod 644 $TLS/n8watch.pem
echo "[+] $(openssl x509 -in $TLS/n8watch.pem -noout -subject -enddate | tr '\n' ' ')"

echo "── 3/7 Secrets (root only – Apache reads them as root when it starts)"
if (( ENTRA )); then
install -d -o root -g root -m 700 $SSO
if [[ ! -s $SSO/oidc-secrets.conf || $NEWSECRET == 1 ]]; then
  read -rsp "Client secret of the Entra app (input hidden): " CS; echo
  [[ $CS =~ ^[A-Za-z0-9~._+/=-]{20,256}$ ]] || { echo "[-] that does not look like an Entra client secret (copy the VALUE, not the secret ID)"; exit 1; }
  CP=$(openssl rand -hex 32)
  [[ -s $SSO/oidc-secrets.conf ]] && CP=$(sed -n 's/^OIDCCryptoPassphrase "\(.*\)"$/\1/p' $SSO/oidc-secrets.conf)
  ( umask 077; printf '# written by deploy/install-sso.sh – root only\nOIDCClientSecret "%s"\nOIDCCryptoPassphrase "%s"\n' "$CS" "$CP" > $SSO/oidc-secrets.conf.new )
  mv -f $SSO/oidc-secrets.conf.new $SSO/oidc-secrets.conf; unset CS CP
fi
chown root:root $SSO/oidc-secrets.conf && chmod 600 $SSO/oidc-secrets.conf
echo "[+] $SSO/oidc-secrets.conf (root 0600)"

else
  echo "[*] no Entra ID – no client secret needed"
fi

echo "── 4/7 Console configuration"
WEBCFG=/etc/n8watch-web/web.yaml OLDCFG=""
if [[ -f $WEBCFG ]]; then OLDCFG="$WEBCFG.bak-$(date +%Y%m%d-%H%M%S)"; cp -a "$WEBCFG" "$OLDCFG"; fi
cat > /etc/n8watch-web/web.yaml <<Y
# n8watch-web console behind Apache with a sign-in page – written by deploy/install-sso.sh
auth: signin
signin: {entra: $( (( ENTRA )) && echo true || echo false ), accounts: $( (( ACCOUNTS )) && echo true || echo false )}
entra: {tenant_id: "$TENANT", client_id: "$CLIENT"}
trusted_proxies: [loopback]
allowed_hosts: ["$HOST", "127.0.0.1", "localhost"]
listen: 127.0.0.1
port: 8088
n8watch_dir: /opt/n8watch
db: $DBDIR/n8web.db
audit_log: $DBDIR/audit.jsonl
Y
if [[ -n $OLDCFG ]]; then      # scan limits, SIEM forwarding and other settings made by hand stay
  KEPT=$(python3 -I "$SRC/../keep-settings.py" "$OLDCFG" "$WEBCFG") || { echo "[-] settings of $OLDCFG not taken over"; cp -a "$OLDCFG" "$WEBCFG"; exit 1; }
  echo "    previous file: $OLDCFG${KEPT:+ · kept: $KEPT}"
fi
chown root:root /etc/n8watch-web/web.yaml && chmod 644 /etc/n8watch-web/web.yaml
echo "[+] /etc/n8watch-web/web.yaml"

sub() { H="$HOST" T="$TENANT" C="$CLIENT" U="$WUSER" D="$DBDIR" E="$ENTRA" python3 -I -c '
import os, re, sys
s = open(sys.argv[1]).read()
# blocks between "#@ENTRA{" and "#@ENTRA}" only with Entra ID; the marker lines themselves never
keep = os.environ["E"] == "1"
s = re.sub(r"(?ms)^[ \t]*#@ENTRA\{\n(.*?)^[ \t]*#@ENTRA\}\n", (lambda m: m.group(1)) if keep else "", s)
for k, v in {"@HOST_RE@": re.escape(os.environ["H"]), "@HOST@": os.environ["H"], "@TENANT@": os.environ["T"],
             "@CLIENT@": os.environ["C"], "@USER@": os.environ["U"], "@DBDIR@": os.environ["D"]}.items():
    s = s.replace(k, v)
assert not re.search(r"@[A-Z_]+@", s), "unreplaced placeholder: " + ", ".join(sorted(set(re.findall(r"@[A-Z_]+@", s))))
sys.stdout.write(s)' "$1"; }

echo "── 5/7 Console service"
sub "$SRC/n8web-web.service.in" > /etc/systemd/system/n8web-web.service
systemctl daemon-reload
systemctl enable --now n8web-web.service >/dev/null 2>&1
systemctl restart n8web-web.service
sleep 2
printf '    %-12s %s\n' n8web-web "$(systemctl is-active n8web-web)"

echo "── 6/7 Apache"
a2enmod -q ssl headers proxy proxy_http alias authz_core authz_user >/dev/null
(( ENTRA )) && a2enmod -q auth_openidc >/dev/null
# AP-06: modules this setup does not need (directory listings, server-status, content negotiation, compression,
# Basic auth, old Order/Allow syntax). Only disabled – the package stays; undone if the configuration breaks.
OFF=()
for m in autoindex status negotiation deflate filter auth_basic authn_file access_compat env setenvif; do
  [[ -e /etc/apache2/mods-enabled/$m.load ]] && a2dismod -q -f "$m" >/dev/null 2>&1 && OFF+=("$m")
done
a2dissite -q 000-default >/dev/null 2>&1 || true
sub "$SRC/apache-n8watch.conf.in" > $SITE.new && mv -f $SITE.new $SITE
a2ensite -q n8watch >/dev/null
if ! apache2ctl configtest 2>/dev/null && (( ${#OFF[@]} )); then
  echo "    [!] another Apache configuration needs one of: ${OFF[*]} – re-enabled"
  a2enmod -q "${OFF[@]}" >/dev/null; OFF=()
fi
(( ${#OFF[@]} )) && echo "    modules disabled: ${OFF[*]}  (sudo a2enmod <name> brings one back)"
apache2ctl configtest
systemctl enable apache2 >/dev/null 2>&1
systemctl restart apache2
printf '    %-12s %s\n' apache2 "$(systemctl is-active apache2)"
echo "[+] https://$HOST/"

echo "── 7/7 Still to do"
echo "    firewall: TCP 443 from the admin network only (nftables input chain, before the final drop)"
if (( ENTRA )); then
  echo "    outbound: the VM needs HTTPS to login.microsoftonline.com (sign-in and token check), nothing else"
  echo "    Entra redirect URIs (Web): https://$HOST/oauth2/callback  and  https://$HOST/  (back after sign-out)"
fi
if (( ACCOUNTS )); then
  echo "    local account: sudo -u $WUSER python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml user add <name> --role operator"
fi
echo "    check: curl -s -o /dev/null -w '%{http_code} %{redirect_url}\\n' https://$HOST/   (303 -> /login = the sign-in page)"
