#!/usr/bin/env bash
# n8watch-web – interactive setup wizard
#
#   sudo ./setup.sh
#
# Guides you step by step through every way to install and run n8watch-web (see docs/INSTALL.md):
#   • new installation: production server (HTTPS + sign-in), quick test on one machine, SSH tunnel only,
#     or the scanner alone without a web console
#   • update to this release, rollback
#   • local accounts, certificates, Entra ID client secret, sign-in methods
#   • scope hardening, scan schedule, SIEM forwarding, mail setup, firewall, service account
#   • status and checks
# It drives the project's own installers (deploy/install-core-worker.sh, install-sso.sh, install-worker.sh, n8web.py) –
# nothing is installed differently from the guide. Safe to run again: finished steps are detected and skipped.
set -Eeuo pipefail

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  Paths and settings
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE=/opt/n8watch
WEBOPT=/opt/n8watch-web
SCOPE=/etc/n8watch/scope.yaml
ETCWEB=/etc/n8watch-web
WEBCFG=$ETCWEB/web.yaml
WORKERCFG=$ETCWEB/worker.yaml
TLS=$ETCWEB/tls
STATE=$ETCWEB/setup.env
STAMP=$(date +%Y%m%d-%H%M%S)
VERSION=$(head -n1 "$HERE/VERSION" 2>/dev/null || true)      # version of the release in this folder

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  Look and feel
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  E=$'\e['; R="${E}0m"; B="${E}1m"; D="${E}2m"
  CY="${E}38;5;51m"; YE="${E}38;5;229m"
else
  E="" R="" B="" D="" CY="" YE=""
fi
c() { [[ -n $E ]] && printf '%s%sm%s%s' "$E" "$1" "$2" "$R" || printf '%s' "$2"; }

banner() {
  [[ -t 1 ]] && clear
  local cols; cols=$(tput cols 2>/dev/null || echo 80)
  local MOON=('    ▄▄███▀▀' '   ▄██▀    ' ' ▐██▌    * ' ' ▐██▌      ' '  ▀██▄   · ' '    ▀▀███▄▄')
  local N=('███╗   ██╗' '████╗  ██║' '██╔██╗ ██║' '██║╚██╗██║' '██║ ╚████║' '╚═╝  ╚═══╝')
  local EI=(' ██████╗     ██████╗ ' '██╔════██╗ ██╔════██╗' '██║      ██╗      ██║' '██║    ██╔╝██╗    ██║' '╚██████╔╝   ╚██████╔╝' ' ╚═════╝     ╚═════╝ ')
  local W=('██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗' '██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║' '██║ █╗ ██║███████║   ██║   ██║     ███████║' '██║███╗██║██╔══██║   ██║   ██║     ██╔══██║' '╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║' ' ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝')
  local SH=('38;5;51' '38;5;50' '38;5;44' '38;5;43' '38;5;37' '38;5;30')
  echo
  if (( cols >= 96 )); then
    local i y
    for i in 0 1 2 3 4 5; do
      y='38;5;229'; (( i == 5 )) && y='38;5;186'
      printf '  %s  %s %s %s\n' "$(c '38;5;229' "${MOON[$i]}")" "$(c "${SH[$i]}" "${N[$i]}")" "$(c "$y" "${EI[$i]}")" "$(c "${SH[$i]}" "${W[$i]}")"
    done
    printf '%15s%s\n' "" "$(c 2 '// scans while you sleep · read-only network audit · again and again')"
  else
    printf '  %s %s %s %s\n' "$(c '38;5;229' '☾')" "$(c '38;5;51' '┌┐┌')" "$(c '38;5;229' '╭─╮ ╭─╮')" "$(c '38;5;51' '┬ ┬┌─┐┌┬┐┌─┐┬ ┬')"
    printf '    %s %s %s\n' "$(c '38;5;44' '│││')" "$(c '38;5;229' '│  ╳  │')" "$(c '38;5;44' '│││├─┤ │ │  ├─┤')"
    printf '    %s %s %s\n' "$(c '38;5;37' '┘└┘')" "$(c '38;5;229' '╰─╯ ╰─╯')" "$(c '38;5;37' '└┴┘┴ ┴ ┴ └─┘┴ ┴')"
    printf '    %s\n' "$(c 2 '// scans while you sleep')"
  fi
  echo
  printf '  %s%s%s  %s\n' "$B" "Setup wizard${VERSION:+ $VERSION}" "$R" "$(c 2 "· release folder $HERE")"
  rule
}
rule()  { local w; w=$(tput cols 2>/dev/null || echo 80); (( w > 100 )) && w=100; printf '%s\n' "$(c 2 "$(printf '─%.0s' $(seq 1 "$w"))")"; }
title() { echo; printf '%s%s▌ %s%s\n' "$B" "$CY" "$*" "$R"; }
info()  { printf '  %s\n' "$*"; }
hint()  { printf '  %s\n' "$(c 2 "$*")"; }
ok()    { printf '  %s %s\n' "$(c '38;5;79' '✔')" "$*"; }
warn()  { printf '  %s %s\n' "$(c '38;5;215' '!')" "$*"; }
err()   { printf '  %s %s\n' "$(c '38;5;203' '✘')" "$*"; }
die()   { err "$*"; exit 1; }
pause() { echo; read -r -p "  $(c 2 'Press Enter to continue …') " _ || true; }

# ask VAR "question" "default" [validator]   – Enter takes the default; the validator must return 0 for valid input
ask() {
  local __v=$1 __q=$2 __d=${3:-} __f=${4:-} __a
  while :; do
    if [[ -n $__d ]]; then read -r -p "  ${YE}?${R} $__q ${D}[$__d]${R}: " __a || exit 1; __a=${__a:-$__d}
    else read -r -p "  ${YE}?${R} $__q: " __a || exit 1; fi
    __a=$(printf '%s' "$__a" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    if [[ -z $__f ]] || "$__f" "$__a"; then printf -v "$__v" '%s' "$__a"; return 0; fi
  done
}
# yesno "question" y|n   – 0 = yes
yesno() {
  local __a __d=${2:-n} __h="y/N"; [[ $__d == y ]] && __h="Y/n"
  while :; do
    read -r -p "  ${YE}?${R} $1 ${D}[$__h]${R}: " __a || exit 1
    __a=${__a:-$__d}
    case ${__a,,} in y|yes) return 0 ;; n|no) return 1 ;; esac
  done
}
# choose VAR "question" "option 1" "option 2" …   – VAR gets the number (1…n)
choose() {
  local __v=$1 __q=$2; shift 2
  local __i=1 __o
  echo; printf '  %s%s%s\n' "$B" "$__q" "$R"
  for __o in "$@"; do printf '    %s  %s\n' "$(c '38;5;51' "$__i)")" "$__o"; __i=$((__i + 1)); done
  local __n=$#
  ask "$__v" "Choose 1-$__n" "" "_is_choice_$__n"
}
for __k in $(seq 1 12); do eval "_is_choice_$__k() { [[ \$1 =~ ^[0-9]+\$ ]] && (( \$1 >= 1 && \$1 <= $__k )) || { err 'please type one of the numbers'; return 1; }; }"; done

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  Validators
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
v_fqdn() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$ ]] || { err "a DNS name with a dot, e.g. n8watch.corp.example"; return 1; }; }
v_guid() { [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || { err "a GUID like 12345678-abcd-…"; return 1; }; }
v_user() { [[ $1 =~ ^[a-z_][a-z0-9_-]{0,31}$ && $1 != root ]] || { err "a Linux user name (not root)"; return 1; }; }
v_acct() { [[ $1 =~ ^[a-z][a-z0-9._-]{1,31}$ ]] || { err "lower case letters, digits, . _ - (2-32 characters, starting with a letter)"; return 1; }; }
v_net()  { python3 -I -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$1" 2>/dev/null || { err "a network like 10.0.10.0/24"; return 1; }; }
v_nets() { local x; [[ -n $1 ]] || { err "at least one entry"; return 1; }
  for x in ${1//,/ }; do python3 -I -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$x" 2>/dev/null || { err "not an IP or network: $x"; return 1; }; done; }
v_hostorip() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$ ]] || { err "a host name or IP address"; return 1; }; }
v_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( $1 >= 1 && $1 <= 65535 )) || { err "a port number"; return 1; }; }
v_file() { [[ -f $1 ]] || { err "file not found: $1"; return 1; }; }
v_cal()  { systemd-analyze calendar "$1" >/dev/null 2>&1 || { err "not a valid systemd calendar expression (e.g. \"Mon..Fri *-*-* 10:30:00\")"; return 1; }; }
v_any()  { [[ -n $1 ]] || { err "please enter a value"; return 1; }; }
v_ip()   { python3 -I -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$1" 2>/dev/null || { err "an IP address like 10.0.20.10"; return 1; }; }

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
trap 'err "stopped at line $LINENO: $BASH_COMMAND"; hint "Fix the cause and start the wizard again – finished steps are detected and skipped."' ERR

save_state() {   # remembers the answers of the last installation (defaults for the next run)
  install -d -o root -g root -m 755 "$ETCWEB"
  ( umask 077
    { printf '# n8watch-web setup wizard – answers of the last run (no secrets)\n'
      local k; for k in MODE HOST SVC SIGNIN TENANT CLIENT ADMINNET; do printf '%s=%q\n' "$k" "${!k:-}"; done
    } > "$STATE" )
}
load_state() {
  MODE="" HOST="" SVC="" SIGNIN="" TENANT="" CLIENT="" ADMINNET=""
  if [[ -f $STATE && $(stat -c %u "$STATE") == 0 ]]; then
    # shellcheck disable=SC1090
    source "$STATE"
  fi
}

# YAML edit that keeps comments: yset FILE section.key 'value'   (section "" = top level, e.g. ".siem")
YSET_PY='
import os, re, shutil, stat, sys, yaml
os.umask(0o077)
path, dotted, value = sys.argv[1], sys.argv[2], sys.argv[3]
sec, key = dotted.split(".", 1)
text = open(path, encoding="utf-8").read()
lines = text.split("\n")
ind = "  " if sec else ""
def block_end(start):
    i = start + 1
    while i < len(lines) and (lines[i] == "" or lines[i].startswith(" ") or lines[i].startswith("#") and not re.match(r"^#\s*\w+:", lines[i])):
        i += 1
    return i
lo, hi = 0, len(lines)
if sec:
    h = next((i for i, l in enumerate(lines) if re.match(rf"^{re.escape(sec)}:\s*(#.*)?$", l)), None)
    if h is None:
        lines += [f"{sec}:"]; h = len(lines) - 1
    lo, hi = h + 1, block_end(h)
new = f"{ind}{key}: {value}"
act = next((i for i in range(lo, hi) if re.match(rf"^{ind}{re.escape(key)}:", lines[i])), None)
com = next((i for i in range(lo, hi) if re.match(rf"^{ind}#\s*{re.escape(key)}:", lines[i])), None)
if act is not None:
    j = act + 1                                  # drop the old block value (deeper indented lines)
    while j < len(lines) and lines[j].startswith(ind + "  ") and not lines[j].strip().startswith("#"):
        j += 1
    lines[act:j] = [new]
elif com is not None:
    lines[com] = new
elif sec:
    lines.insert(lo, new)
else:
    if lines and lines[-1] == "": lines.insert(len(lines) - 1, new)
    else: lines.append(new)
out = "\n".join(lines)
cfg = yaml.safe_load(out) or {}
got = (cfg.get(sec) or {}).get(key) if sec else cfg.get(key)
if got != yaml.safe_load(value):
    sys.exit(f"check failed: {dotted} reads back as {got!r}")
st = os.stat(path)
shutil.copy2(path, f"{path}.bak-{sys.argv[4]}")
tmp = path + ".new"
with open(tmp, "w", encoding="utf-8") as fh: fh.write(out)
os.chown(tmp, st.st_uid, st.st_gid); os.chmod(tmp, stat.S_IMODE(st.st_mode)); os.replace(tmp, path)
'
yset() { python3 -I -c "$YSET_PY" "$1" "$2" "$3" "$STAMP"; }
yget() { python3 -I -c 'import sys,yaml
c = yaml.safe_load(open(sys.argv[1])) or {}
for k in sys.argv[2].split("."):
    c = c.get(k) if isinstance(c, dict) else None
print("" if c is None else (str(c).lower() if isinstance(c, bool) else c))' "$1" "$2" 2>/dev/null || true; }

svc_user() {   # owner of the database folder = the web user
  local db=""
  [[ -f $WORKERCFG ]] && db=$(yget "$WORKERCFG" db)
  [[ -z $db && -f $WEBCFG ]] && db=$(yget "$WEBCFG" db)
  [[ -n $db ]] || return 0
  local d u; d=$(dirname "$db")
  # the folder lies in the web user's home: a link there, or a folder of root, never decides whose commands are run
  [[ -d $d && ! -L $d ]] || return 0
  u=$(stat -c %U "$d"); [[ $u != root && $u != UNKNOWN ]] && printf '%s' "$u" || true
}
dbdir() { local u=${1:-$(svc_user)}; [[ -n $u ]] && printf '%s/.local/share/n8watch-web' "$(getent passwd "$u" | cut -d: -f6)" || true; }
current() {   # what is installed right now
  CUR_AUTH=$(yget "$WEBCFG" auth); CUR_HOST="" CUR_ENTRA="" CUR_ACCTS="" CUR_TENANT="" CUR_CLIENT=""
  if [[ -f $WEBCFG ]]; then
    CUR_HOST=$(python3 -I -c 'import sys,yaml; h=(yaml.safe_load(open(sys.argv[1])) or {}).get("allowed_hosts") or [""]; print(h[0])' "$WEBCFG" 2>/dev/null || true)
    CUR_ENTRA=$(yget "$WEBCFG" signin.entra); CUR_ACCTS=$(yget "$WEBCFG" signin.accounts)
    CUR_TENANT=$(yget "$WEBCFG" entra.tenant_id); CUR_CLIENT=$(yget "$WEBCFG" entra.client_id)
    [[ $CUR_AUTH == entra ]] && CUR_ENTRA=true
  fi
  CUR_SVC=$(svc_user)
}
core_installed()   { [[ -f $CORE/scripts/n8watch.py && -f $SCOPE ]]; }
worker_installed() { [[ -f $WEBOPT/n8web.py && -f /etc/systemd/system/n8web-worker.service && -f $WORKERCFG ]]; }
n8w()   { python3 -I "$CORE/scripts/n8watch.py" --config "$SCOPE" "$@"; }
n8web() { local u; u=$(svc_user); [[ -n $u && $u != root ]] || die "no web user found – install first (the database folder must belong to the web user, not to root)"; runuser -u "$u" -- python3 -I "$WEBOPT/n8web.py" -c "$WEBCFG" "$@"; }
refresh_units() {   # the timer services belong to the scanner version: rewrite the installed ones, leave the timers alone
  compgen -G "/etc/systemd/system/n8watch-*.service" >/dev/null || return 0
  if n8w install-schedule --refresh | sed 's/^/    /'; then ok "scan services brought to this version"
  else warn "scan services not updated – run: sudo python3 -I $CORE/scripts/n8watch.py --config $SCOPE install-schedule --refresh"; fi
}
need_release() {
  [[ -f $HERE/deploy/install-core-worker.sh && -f $HERE/deploy/install-sso.sh && -f $HERE/deploy/keep-settings.py && -f $HERE/core/install.sh ]] || die "run this wizard from the unpacked n8watch-web release folder"
  [[ $HERE != "$WEBOPT" ]] || die "you started the installed copy in $WEBOPT – start ./setup.sh from the unpacked release folder"
}

sso_run() {   # install-sso.sh with the given sign-in settings: sso_run HOST SVC ENTRA(0/1) ACCOUNTS(0/1) TENANT CLIENT [extra …]
  local h=$1 u=$2 en=$3 ac=$4 t=$5 cl=$6; shift 6
  local a=(--host "$h" --user "$u")
  (( en )) && a+=(--tenant "$t" --client "$cl")
  (( ac )) && a+=(--accounts)
  ( cd "$HERE" && ./deploy/install-sso.sh "${a[@]}" "$@" )
}
sso_rerun_current() {   # same sign-in as now, e.g. after an update or a new certificate
  current
  [[ $CUR_AUTH == signin || $CUR_AUTH == entra ]] || { warn "no web sign-in configured (auth: ${CUR_AUTH:-none}) – nothing to do"; return 0; }
  local en=0 ac=0; [[ $CUR_ENTRA == true ]] && en=1; [[ $CUR_ACCTS == true ]] && ac=1
  sso_run "$CUR_HOST" "${1:-$CUR_SVC}" "$en" "$ac" "$CUR_TENANT" "$CUR_CLIENT" "${@:2}"
}

wait_active() {   # wait_active unit – active and not restarting
  local u=$1 i
  for i in $(seq 1 10); do sleep 1; [[ $(systemctl is-active "$u" 2>/dev/null) == active ]] && break; done
  sleep 3
  if [[ $(systemctl is-active "$u" 2>/dev/null) != active ]] || (( $(systemctl show "$u" -p NRestarts --value 2>/dev/null || echo 0) > 0 )); then
    err "$u does not stay up:"; journalctl -u "$u" -n 15 --no-pager | sed 's/^/    /' || true
    hint "The last [-] line names the reason (Troubleshooting in docs/INSTALL.md)."
    return 1
  fi
  ok "$u active"
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  Building blocks (used by the installation and by the maintenance menus)
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
# apt without any prompt: no keyboard input (</dev/null), no debconf/needrestart/apt-listchanges dialogs,
# keep changed config files, wait for a lock held by another apt run instead of failing
apt_q() {
  env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 APT_LISTCHANGES_FRONTEND=none UCF_FORCE_CONFFOLD=1 \
    "$@" -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold </dev/null
}
apt_ready() {   # another package run active? interrupted dpkg? say so instead of hanging silently
  local busy; busy=$(pgrep -a -x 'apt|apt-get|aptitude|dpkg|unattended-upgr|packagekitd|synaptic' 2>/dev/null || true)
  if [[ -n $busy ]]; then
    warn "another package program is running – waiting up to 5 minutes for it to finish:"
    printf '%s\n' "$busy" | sed 's/^/      /'
    hint "If it never ends: in a second terminal  sudo systemctl stop unattended-upgrades packagekit  (or end the apt run there)"
  fi
  if [[ -n $(dpkg --audit 2>/dev/null) || -n $(ls -A /var/lib/dpkg/updates 2>/dev/null) ]]; then
    warn "an earlier package installation was interrupted – finishing it (dpkg --configure -a)"
    env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a dpkg --force-confdef --force-confold --configure -a </dev/null
  fi
}
pkg_ok() { [[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null) == "install ok installed" ]]; }
apt_install() {   # apt_install pkg … – only what is missing, with visible progress
  local missing=() x
  for x in "$@"; do pkg_ok "$x" || missing+=("$x"); done
  (( ${#missing[@]} )) || { ok "already installed: $*"; return 0; }
  apt_ready
  info "apt update …"
  timeout 600 env DEBIAN_FRONTEND=noninteractive apt-get update -q -o DPkg::Lock::Timeout=300 </dev/null 2>&1 \
    | { grep -vE '^(Hit|Get|Ign|Reading)' || true; } | sed 's/^/    /' \
    || { err "apt update failed or took longer than 10 minutes – check the network / mirror (/etc/apt/sources.list)"; return 1; }
  info "apt install ${missing[*]}"
  apt_q apt-get install -y -q "${missing[@]}" 2>&1 | { grep -E '^(Setting up|E:|W:|Waiting)' || true; } | uniq | sed 's/^/    /' \
    || { err "apt install failed – run by hand to see why:  sudo apt-get install ${missing[*]}"; return 1; }
  for x in "${missing[@]}"; do pkg_ok "$x" || { err "$x not installed"; return 1; }; done
  ok "installed: ${missing[*]}"
}

do_packages() {   # do_packages web(0/1) entra(0/1)
  title "Packages"
  local p=(nftables unzip qrencode openssl curl python3-yaml python3-jinja2)
  (( $1 )) && p+=(python3-fastapi python3-uvicorn python3-httpx)
  (( $1 )) && [[ $MODE != tunnel ]] && p+=(apache2 python3-jwt)
  (( $2 )) && p+=(libapache2-mod-auth-openidc)
  apt_install "${p[@]}"
}

do_service_account() {   # do_service_account NAME
  title "Service account $1"
  if id "$1" >/dev/null 2>&1; then ok "exists"; return 0; fi
  useradd --system --user-group --create-home --home-dir "/var/lib/$1" --shell /usr/sbin/nologin "$1"
  chmod 700 "/var/lib/$1"
  ok "created – no sudo, no login shell (the console and its database belong to it)"
}

do_core() {   # do_core WEBUSER  ("" = scanner only, no worker / console)
  title "Scanner (hardened n8watch core)$([[ -n $1 ]] && echo " and worker")"
  if core_installed && { [[ -z $1 ]] || worker_installed; }; then
    ok "already installed ($CORE$([[ -n $1 ]] && echo ", $WEBOPT"))"
    yesno "Run the core installer again (e.g. to change scope, domain or the audit account)?" n || return 0
  elif core_installed && [[ -n $1 ]]; then
    ok "scanner already installed ($CORE) – adding the worker and the console"
    if ! yesno "Run the core installer again first (e.g. to change scope, domain or the audit account)?" n; then
      ( cd "$HERE" && ./deploy/install-worker.sh "$1" )
      worker_installed || die "the worker installer did not finish – see above"
      ok "worker installed"; return 0
    fi
  fi
  info "The core installer asks its own questions now. Suggested answers:"
  echo
  hint "  Question                           Answer"
  printf '    %-34s %s\n' "Install packages with apt"            "yes"
  printf '    %-34s %s\n' "Copy n8watch to /opt/n8watch"         "yes (required for the timers$([[ -n $1 ]] && echo " and the worker"))"
  printf '    %-34s %s\n' "Install RelayInformer"                "yes, if you have MSSQL servers"
  printf '    %-34s %s\n' "Project name"                         "title of the reports"
  printf '    %-34s %s\n' "AD domain / IP of a DC"               "e.g. corp.example / 10.0.20.10"
  printf '    %-34s %s\n' "Interface"                            "usually eth0"
  printf '    %-34s %s\n' "Scope"                                "all networks to audit, comma-separated"
  printf '    %-34s %s\n' "Exclusions"                           "telephony, tills, OT, fragile devices"
  printf '    %-34s %s\n' "Time windows"                         "no (the wizard sets the schedule later)"
  printf '    %-34s %s\n' "Audit user + password"                "normal domain user without admin rights"
  printf '    %-34s %s\n' "Set up the schedule now"              "no (the wizard does it later)"
  echo
  yesno "Start the core installer now?" y || die "stopped – start the wizard again when you are ready"
  if [[ -n $1 ]]; then
    ( cd "$HERE" && ./deploy/install-core-worker.sh "$1" )
    core_installed && worker_installed || die "the installer did not finish (answer 'yes' to the protected install location)"
    ok "scanner and worker installed"
  else
    ( cd "$HERE/core" && ./install.sh )
    core_installed || die "the scanner is not in $CORE (answer 'yes' to the protected install location) – manual runs: sudo $HERE/core/scripts/n8watch.py run"
    ok "scanner installed ($CORE)"
  fi
}

check_dc_scope() {   # the core refuses a DC outside scope.include (or excluded) – offer the fix instead of a restart loop
  core_installed || return 0
  local r; r=$(python3 -I -c 'import ipaddress,sys,yaml
c = yaml.safe_load(open(sys.argv[1])) or {}
dc = str((c.get("ad") or {}).get("dc_ip") or "")
inc = list((c.get("scope") or {}).get("include") or []); exc = list((c.get("scope") or {}).get("exclude") or [])
try: a = ipaddress.ip_address(dc)
except ValueError: print("ok"); sys.exit()
hit = [e for e in exc if a in ipaddress.ip_network(e, strict=False)]
if hit: print("excluded", dc, *hit)
elif not any(a in ipaddress.ip_network(i, strict=False) for i in inc): print("outside", dc, *inc)
else: print("ok")' "$SCOPE" 2>/dev/null || echo ok)
  local kind dc rest; read -r kind dc rest <<< "$r"
  [[ $kind == ok ]] && return 0
  title "Domain controller and scope"
  if [[ $kind == outside ]]; then
    err "the domain controller $dc is not in the scope (${rest// /, }) – n8watch only contacts addresses in the scope"
    local a; choose a "How do you want to fix it?" \
      "add only the DC ($dc/32) to the scope (recommended – the AD checks need it)" \
      "add a whole network to the scope (e.g. the DC network)" "I entered the wrong DC – correct its IP" "stop – I'll fix $SCOPE myself"
    case $a in
      1) scope_add "$dc/32" ;;
      2) local n; ask n "Network to add" "$(python3 -I -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1] + "/24", strict=False))' "$dc")" v_net; scope_add "$n" ;;
      3) local ip; ask ip "IP of a domain controller inside the scope" "" v_ip; yset "$SCOPE" ad.dc_ip "$ip"; ok "ad.dc_ip = $ip" ;;
      4) die "edit scope.include / ad.dc_ip in $SCOPE (sudo nano $SCOPE), then start the wizard again" ;;
    esac
  else
    err "the domain controller $dc is excluded from the scope by: ${rest// /, }"
    yesno "Remove ${rest// /, } from the exclusions?" y || die "edit scope.exclude / ad.dc_ip in $SCOPE, then start the wizard again"
    python3 -I -c 'import sys,yaml; print(yaml.safe_dump([x for x in (yaml.safe_load(open(sys.argv[1]))["scope"].get("exclude") or []) if x not in sys.argv[2:]], default_flow_style=True).strip())' "$SCOPE" $rest \
      | { read -r lit; yset "$SCOPE" scope.exclude "$lit"; }
    ok "exclusion removed"
  fi
  check_dc_scope
}
scope_add() {
  local lit; lit=$(python3 -I -c 'import sys,yaml; inc = list((yaml.safe_load(open(sys.argv[1]))["scope"].get("include") or [])); inc.append(sys.argv[2]); print(yaml.safe_dump(inc, default_flow_style=True).strip())' "$SCOPE" "$1")
  yset "$SCOPE" scope.include "$lit"
  ok "scope.include = $lit"
  hint "The scope now contains $1 – it is scanned like every other address in the scope."
}

prepare_output() {   # the worker needs <output_dir>/runs before the first scan – create it like n8watch does
  core_installed || return 0
  local od; od=$(yget "$SCOPE" output_dir); od=${od:-/var/lib/n8watch}
  local sub made=0
  install -d -o root -g root -m 700 "$od"
  for sub in runs reports; do [[ -d $od/$sub ]] || { install -d -o root -g root -m 700 "$od/$sub"; made=1; }; done
  (( made )) && ok "results folder prepared: $od/runs (root only, as n8watch creates it)"
  return 0
}

do_worker() {
  title "Worker (scan queue, import, archive – creates the database)"
  check_dc_scope
  prepare_output
  systemctl enable n8web-worker >/dev/null 2>&1 || true
  systemctl reset-failed n8web-worker >/dev/null 2>&1 || true
  systemctl restart n8web-worker
  wait_active n8web-worker
}

do_harden_scope() {
  title "Scope hardening (audit account allowlist, verified LDAPS)"
  core_installed || { err "install the scanner first"; return 1; }
  hint "The hardened core logs the audit account on only to hosts on an allowlist and talks LDAP only verified."
  hint "Exception: the MSSQL EPA check logs on to every SQL instance in the scan scope (mssql_epa.only_allowlist: true restricts it)."
  local dc; dc=$(yget "$SCOPE" ad.dc_ip)
  if yesno "Set the allowlist (where the audit account may log on)?" y; then
    local nets; ask nets "Hosts/networks, comma-separated (the DC plus your server networks)" "${dc}" v_nets
    printf '%s\n' ${nets//,/ } > /etc/n8watch/auth-allowlist.txt
    chown root:root /etc/n8watch/auth-allowlist.txt; chmod 0644 /etc/n8watch/auth-allowlist.txt
    yset "$SCOPE" ad.auth_scope_file /etc/n8watch/auth-allowlist.txt
    yset "$SCOPE" ad.auth_members_only true
    ok "/etc/n8watch/auth-allowlist.txt ($(wc -l < /etc/n8watch/auth-allowlist.txt) entries)"
  fi
  if yesno "Set the domain CA for LDAPS (without it the authenticated LDAP checks show \"not checked\")?" y; then
    hint "Export the root certificate of your AD CA (PowerShell: Export-Certificate … -Type CERT) and copy it here."
    local ca fq; ask ca "Path to the CA root certificate file (.cer, .crt or .pem – any encoding)" "" v_file
    if openssl x509 -in "$ca" -noout 2>/dev/null; then openssl x509 -in "$ca" -out /etc/n8watch/domain-ca.pem
    else openssl x509 -inform DER -in "$ca" -out /etc/n8watch/domain-ca.pem || { err "not a certificate"; return 1; }; fi
    chown root:root /etc/n8watch/domain-ca.pem; chmod 0644 /etc/n8watch/domain-ca.pem
    info "$(openssl x509 -in /etc/n8watch/domain-ca.pem -noout -subject -fingerprint -sha256 | tr '\n' ' ')"
    hint "Compare the fingerprint with what your PKI team publishes."
    ask fq "Name of the DC as in its certificate (FQDN)" "" v_fqdn
    local rc; rc=$(timeout 15 openssl s_client -connect "${dc}:636" -CAfile /etc/n8watch/domain-ca.pem -verify_hostname "$fq" </dev/null 2>/dev/null | grep 'Verify return code' || true)
    if [[ $rc == *"0 (ok)"* ]]; then ok "LDAPS to $dc verified ($fq)"; else warn "LDAPS test: ${rc:-no answer from $dc:636} – check CA, name and firewall"; fi
    yset "$SCOPE" ad.ldaps_ca /etc/n8watch/domain-ca.pem
    yset "$SCOPE" ad.dc_name "$fq"
  fi
  local seg; choose seg "In which network segment is the scanner?" "client network (NWATCH-034 client isolation is checked)" "server network" "skip"
  case $seg in 1) yset "$SCOPE" scan.segment_type client ;; 2) yset "$SCOPE" scan.segment_type server ;; esac
  info "preflight:"; n8w preflight | sed 's/^/    /' || true
  hint "Fix all [-] lines; [!] means that check will show \"not checked\"."
}

do_cert() {   # do_cert HOST allow_selfsigned(0/1) default_choice
  title "Server certificate for $1"
  install -d -o root -g root -m 700 "$TLS"
  if [[ -s $TLS/n8watch.key && -s $TLS/n8watch.cer ]] && cert_matches "$TLS/n8watch.cer" "$TLS/n8watch.key" "$1"; then
    ok "certificate present: $(cert_line "$TLS/n8watch.cer")"
    yesno "Keep it?" y && return 0
  fi
  local how opts=("request one from our CA (recommended)" "I already have key and certificate files")
  (( $2 )) && opts+=("self-signed (test only – browsers warn)")
  choose how "Where does the certificate come from?" "${opts[@]}"
  case $how in
    1) cert_from_ca "$1" "$TLS" ;;
    2) local k cf; ask k "Path to the private key" "" v_file; ask cf "Path to the certificate file from the CA (.cer, .crt or .pem – any encoding)" "" v_file
       cert_matches "$cf" "$k" "$1" || return 1
       install -o root -g root -m 600 "$k" "$TLS/n8watch.key"; install -o root -g root -m 644 "$cf" "$TLS/n8watch.cer"
       ok "copied" ;;
    3) openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$TLS/n8watch.key" -out "$TLS/n8watch.cer" \
         -subj "/CN=$1" -addext "subjectAltName=DNS:$1" -addext "extendedKeyUsage=serverAuth" 2>/dev/null
       chmod 600 "$TLS/n8watch.key"; ok "self-signed certificate, valid 365 days" ;;
  esac
}
cert_line() { openssl x509 -in "$1" -noout -subject -enddate 2>/dev/null | tr '\n' ' ' || openssl x509 -inform DER -in "$1" -noout -subject -enddate | tr '\n' ' '; }
cert_matches() {   # cert_matches CERT KEY HOST
  local f=PEM; openssl x509 -in "$1" -noout 2>/dev/null || f=DER
  openssl x509 -inform $f -in "$1" -noout 2>/dev/null || { err "not a certificate: $1"; return 1; }
  [[ $(openssl x509 -inform $f -in "$1" -noout -pubkey | sha256sum) == $(openssl pkey -in "$2" -pubout 2>/dev/null | sha256sum) ]] \
    || { err "certificate and key do not belong together"; return 1; }
  grep -qi "DNS:$3\b" <<< "$(openssl x509 -inform $f -in "$1" -noout -ext subjectAltName 2>/dev/null)" \
    || { err "certificate is not for $3 (subjectAltName)"; return 1; }
}
cert_from_ca() {   # cert_from_ca HOST DIR – key + CSR in DIR, then wait for the certificate
  local h=$1 d=$2
  if [[ ! -s $d/n8watch.key || ! -s $d/n8watch.csr ]] || ! grep -qi "DNS:$h\b" <<< "$(openssl req -in "$d/n8watch.csr" -noout -text 2>/dev/null)"; then
    openssl req -new -newkey rsa:2048 -nodes -keyout "$d/n8watch.key" -out "$d/n8watch.csr" -subj "/CN=$h" \
      -addext "subjectAltName=DNS:$h" -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
      -addext "extendedKeyUsage=serverAuth" 2>/dev/null
    chmod 600 "$d/n8watch.key"
    ok "new key (never leaves this machine) and certificate request"
  else
    ok "certificate request from an earlier run reused"
  fi
  echo; info "Give this request to your CA – a ${B}web server${R} certificate for $h:"; echo
  sed 's/^/    /' "$d/n8watch.csr"; echo
  hint "Active Directory CS (on the CA): certreq -submit -attrib \"CertificateTemplate:<internal template name>\" n8watch.csr n8watch.cer"
  hint "The request is also saved as $d/n8watch.csr"
  while :; do
    local how; choose how "Do you have the certificate?" "yes – paste it here (PEM text)" "yes – it is a file on this machine" "not yet – stop here, I'll run the wizard again later"
    case $how in
      1) info "Paste the certificate including the BEGIN/END lines:"
         local l pem=""
         while IFS= read -r l; do pem+="$l"$'\n'; [[ $l == *"-----END CERTIFICATE-----"* ]] && break; done
         printf '%s' "$pem" > "$d/n8watch.cer.new" ;;
      2) local cf; ask cf "Path to the certificate file from the CA (.cer, .crt or .pem – any encoding)" "" v_file; cp "$cf" "$d/n8watch.cer.new" ;;
      3) info "Your answers are saved. Later: put the certificate at $d/n8watch.cer or start the wizard"
         info "again (${B}sudo ./setup.sh${R} → same choice) and paste it – finished steps are skipped."
         exit 0 ;;
    esac
    if cert_matches "$d/n8watch.cer.new" "$d/n8watch.key" "$h"; then
      mv -f "$d/n8watch.cer.new" "$d/n8watch.cer"; chmod 644 "$d/n8watch.cer"; ok "$(cert_line "$d/n8watch.cer")"; return 0
    fi
    rm -f "$d/n8watch.cer.new"; warn "try again"
  done
}

do_first_account() {   # do_first_account
  title "Local account for the sign-in page"
  hint "Password (at least 14 characters) twice, then scan the QR code with an authenticator app and type a code."
  local n r
  ask n "Account name" "${SUDO_USER:-admin}" v_acct
  if n8web user list 2>/dev/null | awk -v n="$n" '$1 == n {f=1} END {exit !f}'; then ok "$n exists"; return 0; fi
  choose r "Role of $n" "operator – read, mark, start scans, remove devices" "analyst – read and mark" "viewer – read only"
  local roles=(operator analyst viewer)
  n8web user add "$n" --role "${roles[$((r - 1))]}"
}

do_tunnel_console() {   # console without web server: auth local, 127.0.0.1:8088, reached through an SSH tunnel
  title "Console service (SSH tunnel, no sign-in)"
  local u=$1 who; ask who "Your name in marks and the audit log" "${SUDO_USER:-admin}" v_any
  local d; d=$(dbdir "$u")
  [[ -d $d ]] || die "$d missing – the worker creates it (step before)"
  install -d -o root -g root -m 755 "$ETCWEB"
  local keep=""; [[ -f $WEBCFG ]] && cp -a "$WEBCFG" "$WEBCFG.bak-$STAMP"
  cat > "$WEBCFG" <<Y
# n8watch-web console without sign-in – only 127.0.0.1, reached through an SSH tunnel. Written by setup.sh
auth: local
user: "${who//\"/}"
listen: 127.0.0.1
port: 8088
n8watch_dir: $CORE
db: $d/n8web.db
audit_log: $d/audit.jsonl
Y
  if [[ -f $WEBCFG.bak-$STAMP ]]; then      # limits and other settings made by hand stay
    keep=$(python3 -I "$HERE/deploy/keep-settings.py" "$WEBCFG.bak-$STAMP" "$WEBCFG") || die "settings of $WEBCFG.bak-$STAMP not taken over"
    [[ -n $keep ]] && ok "kept: $keep"
  fi
  chown root:root "$WEBCFG"; chmod 644 "$WEBCFG"
  sed -e "s|@USER@|$u|g" -e "s|@DBDIR@|$d|g" -e 's|(behind Apache, Entra ID)|(SSH tunnel, no sign-in)|' \
      -e 's|auth: entra), only on 127.0.0.1:8088 behind Apache. Written by deploy/install-sso.sh|auth: local), only on 127.0.0.1:8088, SSH tunnel. Written by setup.sh|' \
      "$HERE/deploy/sso/n8web-web.service.in" > /etc/systemd/system/n8web-web.service
  systemctl daemon-reload
  if systemctl is-enabled --quiet apache2 2>/dev/null && [[ -e /etc/apache2/sites-enabled/n8watch.conf ]]; then
    a2dissite -q n8watch >/dev/null && systemctl reload apache2 || true
    warn "web sign-in (Apache site n8watch) switched off"
  fi
  systemctl enable n8web-web >/dev/null 2>&1; systemctl restart n8web-web
  wait_active n8web-web
  local ip; ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo; info "Open the console from your workstation through an SSH tunnel:"
  info "  ${B}ssh -L 8088:127.0.0.1:8088 <your-user>@${ip:-<scanner>}${R}   then   ${B}http://127.0.0.1:8088${R}"
  warn "no sign-in: everyone who can log on to this machine can use the console with full rights"
}

do_firewall() {   # do_firewall "22, 443"
  title "Local firewall (nftables)"
  local ports=$1 src=${SSH_CLIENT%% *}
  hint "Inbound only TCP $ports (and ping) from your admin network; everything else is dropped. Outbound stays open."
  local net; ask net "Admin network allowed to connect" "${ADMINNET:-}" v_net
  if [[ -n $src ]] && ! python3 -I -c 'import ipaddress,sys; sys.exit(ipaddress.ip_address(sys.argv[1]) not in ipaddress.ip_network(sys.argv[2], strict=False))' "$src" "$net"; then
    err "your SSH session comes from $src, which is not in $net – that would lock you out. Firewall not changed."
    return 1
  fi
  ADMINNET=$net
  yesno "Drop all other inbound traffic now?" n || { info "firewall unchanged"; return 0; }
  local new=/etc/nftables.conf.new revert=/root/nftables-before-$STAMP.nft
  { echo "flush ruleset"; nft list ruleset 2>/dev/null || true; } > "$revert"
  cat > "$new" <<NFT
#!/usr/sbin/nft -f
# n8watch scanner – written by setup.sh: TCP $ports and ping only from $net
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif "lo" accept
    ip saddr $net tcp dport { $ports } accept
    ip saddr $net icmp type echo-request accept
    icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
    limit rate 10/minute burst 5 packets log prefix "nft-drop-in: " level info
  }
}
NFT
  nft -c -f "$new" || { err "rules invalid – nothing changed"; rm -f "$new"; return 1; }
  nft -f "$new"
  warn "rules are active. Open a ${B}new${R} SSH connection from your workstation now to check you still get in."
  if read -r -t 120 -p "  ${YE}?${R} Type ${B}keep${R} within 2 minutes to keep the rules (otherwise they are undone): " a && [[ $a == keep ]]; then
    [[ -f /etc/nftables.conf ]] && cp -a /etc/nftables.conf "/etc/nftables.conf.bak-$STAMP"
    install -o root -g root -m 755 "$new" /etc/nftables.conf; rm -f "$new"
    systemctl enable nftables >/dev/null 2>&1
    ok "firewall kept and enabled at boot (previous rules: $revert)"
  else
    echo; nft -f "$revert" && rm -f "$new"
    warn "rules undone – nothing changed"
  fi
  hint "Also open TCP ${ports##*, } on your network firewall only from $net."
}

do_schedule() {
  title "Scan schedule (systemd timers)"
  core_installed || { err "install the scanner first"; return 1; }
  hint "Clients are mostly switched on during office hours – daytime scans on weekdays see the most hosts."
  local p d f r w
  choose p "Schedule" \
    "office hours (recommended): discovery Mon-Fri 10:30 · full scan Wed 10:00 · report Thu 07:00 · no time window" \
    "night: discovery Mon-Fri 02:00 · full scan Sun 01:00 · report Mon 06:00 · window 00:30-05:30" \
    "custom" "no schedule (scans only manually / from the console)"
  case $p in
    1) d="Mon..Fri *-*-* 10:30:00" f="Wed *-*-* 10:00:00" r="Thu *-*-* 07:00:00" w='[]' ;;
    2) d="Mon..Fri *-*-* 02:00:00" f="Sun *-*-* 01:00:00" r="Mon *-*-* 06:00:00" w='[["00:30", "05:30"]]' ;;
    3) hint "systemd calendar syntax, e.g. \"Mon..Fri *-*-* 10:30:00\""
       ask d "Host discovery (light)" "Mon..Fri *-*-* 10:30:00" v_cal
       ask f "Full scan (all checks)" "Wed *-*-* 10:00:00" v_cal
       ask r "Weekly HTML report (does not scan)" "Thu *-*-* 07:00:00" v_cal
       if yesno "Allow scheduled and manual scans only in a time window? (console scans always run)" n; then
         local a b; ask a "Window from (HH:MM)" "00:30"; ask b "Window to (HH:MM)" "05:30"
         [[ $a =~ ^[0-2][0-9]:[0-5][0-9]$ && $b =~ ^[0-2][0-9]:[0-5][0-9]$ ]] || { err "format HH:MM"; return 1; }
         w="[[\"$a\", \"$b\"]]"
       else w='[]'; fi ;;
    4) info "no schedule – later: this wizard, menu \"Optional setup\""; return 0 ;;
  esac
  yset "$SCOPE" schedule.discovery "\"$d\""; yset "$SCOPE" schedule.full "\"$f\""
  yset "$SCOPE" schedule.report "\"$r\""; yset "$SCOPE" schedule.windows "$w"
  ok "schedule written to $SCOPE"
  n8w install-schedule | sed 's/^/    /'
  hint "Register the scanner's IP as a known scanner in your IPS/SIEM – daytime scans are visible."
}

do_siem() {
  title "Audit trail to the SIEM (syslog)"
  hint "Every sign-in, mark and scan goes to the SIEM; queued while it is not reachable."
  local h p t ca="" lit
  ask h "SIEM host (syslog receiver or a relay in front of it)" "" v_hostorip
  choose t "Transport" "TCP (port 514, unencrypted)" "TLS (port 6514 – the receiver or a relay in front of it must accept TLS)"
  if (( t == 1 )); then ask p "Port" 514 v_port; lit="{host: $h, port: $p, transport: tcp}"
  else
    ask p "Port" 6514 v_port
    local caf; ask caf "CA certificate of the receiver (PEM)" "" v_file
    install -o root -g root -m 644 "$caf" "$ETCWEB/siem-ca.pem"; ca="$ETCWEB/siem-ca.pem"
    lit="{host: $h, port: $p, transport: tls, ca: $ca}"
  fi
  local fcfg
  for fcfg in "$WEBCFG" "$WORKERCFG" "$SCOPE"; do [[ -f $fcfg ]] && yset "$fcfg" .siem "$lit" && ok "$fcfg"; done
  systemctl restart n8web-worker 2>/dev/null || true
  systemctl is-enabled --quiet n8web-web 2>/dev/null && systemctl restart n8web-web || true
  hint "On the SIEM: accept syslog over TCP from this scanner only, read the part after \"program[pid]: \" as JSON (docs/INSTALL.md)."
  hint "The Audit page shows \"NOT VERIFIED\" until the first entry was delivered (sign out and in again to trigger one)."
}

v_mail() { [[ $1 =~ ^[A-Za-z0-9_%+=~.-]+@([A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]*$ ]] || { err "an address like n8watch@corp.example"; return 1; }; }
v_domains() { local x; [[ -n ${1//[ ,]/} ]] || { err "at least one domain"; return 1; }
  for x in ${1//,/ }; do v_fqdn "$x" 2>/dev/null || { err "not a domain: $x"; return 1; }; done; }
v_url0() { [[ -z $1 || $1 =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$ ]] || { err "an address like https://n8watch.corp.example"; return 1; }; }
do_mail() {   # weekly reports: only the root worker sends, so the settings live in worker.yaml alone
  title "Mail setup"
  [[ -f $WORKERCFG && -f $WEBOPT/n8web/m365.py ]] || { err "needs the installed worker of this version – run the update first (menu 2)"; return 1; }
  hint "Always encrypted. Reports go only to addresses in the domains you name here. Nothing is sent before an operator"
  hint "switches a report on in the console (Scans → Scan profiles)."
  local a
  if [[ -n $(yget "$WORKERCFG" mail.from) ]]; then
    choose a "Already set up ($(yget "$WORKERCFG" mail.from)). What do you want to do?" "enter new settings" "send a test e-mail" "switch e-mail off" "back"
    case $a in
      2) mail_test; return ;;
      3) yesno "Really switch e-mail off?" n || return 0
         yset "$WORKERCFG" .mail "{}"; systemctl restart n8web-worker 2>/dev/null || true; ok "nothing is sent any more"; return 0 ;;
      4) return 0 ;;
    esac
  fi
  load_state
  choose a "How are the e-mails sent?" "Microsoft 365 – app registration with a certificate, no password, only port 443" "SMTP – any mail server"
  if (( a == 1 )); then mail_m365; else mail_smtp; fi
}
mail_smtp() {
  local h t p sec=starttls ca="" from user="" pw="" pf="" files=()
  ask h "Mail server" "" v_hostorip
  choose t "Encryption" "STARTTLS (port 587)" "TLS (port 465)"
  if (( t == 2 )); then sec=tls; ask p "Port" 465 v_port; else ask p "Port" 587 v_port; fi
  if yesno "Is the mail server's certificate from your own (internal) CA?" n; then
    local caf; ask caf "CA certificate (PEM)" "" v_file
    openssl x509 -in "$caf" -noout 2>/dev/null || { err "not a PEM certificate: $caf"; return 1; }
    install -o root -g root -m 644 "$caf" "$ETCWEB/mail-ca.pem"; ca="$ETCWEB/mail-ca.pem"
  fi
  ask from "Sender address" "" v_mail
  if yesno "Does the mail server need a sign-in?" n; then
    ask user "User name at the mail server" "$from" v_any
    read -r -s -p "  ${YE}?${R} Password (not shown): " pw || exit 1; echo
    [[ -n $pw ]] || { err "no password entered"; return 1; }
    pf="$ETCWEB/mail-password"
    ( umask 077; printf '%s\n' "$pw" > "$pf.new" ); chown root:root "$pf.new"; pw=""
    files=(-- "$pf")                       # takes the place of the old one together with the settings
  fi
  hint "Firewall: TCP $p from this scanner to $h."
  mail_save "$from" host "$h" port "$p" security "$sec" ca "$ca" user "$user" password_file "$pf" "${files[@]}"
}
mail_m365() {   # the private key is created here and never leaves this machine; only the certificate is uploaded
  apt_install python3-jwt python3-cryptography openssl || return 1
  local from tenant client obj other key="$ETCWEB/mail-m365.key" cer="$ETCWEB/mail-m365.cer" new=0
  ask from "Sender: address of the mailbox the reports come from" "$(yget "$WORKERCFG" mail.from)" v_mail
  if [[ -f $key.new && -f $cer.new ]]; then new=1; info "Going on with the certificate that was created last time."
  elif [[ ! -f $key || ! -f $cer ]]; then new=1
  elif yesno "Create a new certificate? (no = keep the one valid until $(openssl x509 -in "$cer" -noout -enddate | cut -d= -f2))" n; then new=1; fi
  if (( new )) && [[ ! -f $key.new || ! -f $cer.new ]]; then
    ( umask 077; openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 730 -subj "/CN=n8watch mail" -keyout "$key.new" -out "$cer.new" 2>/dev/null ) \
      || { rm -f "$key.new" "$cer.new"; err "certificate not created"; return 1; }
    chown root:root "$key.new" "$cer.new"; chmod 600 "$key.new"; chmod 644 "$cer.new"
  fi
  if (( new )); then
    ok "certificate created, valid for two years. The private key stays on this machine."
    info "Save these lines on your PC as n8watch-mail.cer (this is the public part, not a secret):"; echo
    cat "$cer.new"; echo
  fi
  local files=(); if (( new )); then files=(-- "$key" "$cer"); fi
  if [[ $(yget "$WORKERCFG" mail.via) == microsoft365 && $(yget "$WORKERCFG" mail.from) == "$from" ]] \
     && yesno "Same app and mailbox as before, their setup at Microsoft is done? (no = show all steps)" y; then
    if (( new )); then
      info "Upload the new certificate: Entra admin center → App registrations → the app → Certificates & secrets → Certificates"
      hint "The old one stays in use until you go on. Remove it there afterwards."; pause
    fi
    mail_save "$from" via microsoft365 tenant "$(yget "$WORKERCFG" mail.tenant)" client "$(yget "$WORKERCFG" mail.client)" certificate "$cer" key "$key" "${files[@]}"
    return
  fi
  info "1. Microsoft Entra admin center → App registrations → New registration"
  hint "   Name: n8watch mail, only this organization, no redirect URI. Its own app, not the one for the sign-in."
  info "2. In this app: Certificates & secrets → Certificates → Upload certificate → n8watch-mail.cer"
  info "3. Add NO API permission. In particular not Mail.Send: it would let the app send as every mailbox."
  echo
  ask tenant "Directory (tenant) ID, from the app's overview" "$(yget "$WORKERCFG" mail.tenant)" v_guid
  ask client "Application (client) ID, from the app's overview" "$(yget "$WORKERCFG" mail.client)" v_guid
  hint "Not from the app registration: Entra → Enterprise applications → n8watch mail → Object ID."
  ask obj "Object ID of the enterprise application" "" v_guid
  ask other "A second mailbox, to show that the app cannot send as it (for example your own)" "" v_mail
  echo; info "4. Exchange Online PowerShell, as Exchange administrator (paste block by block):"; echo
  cat <<P
Connect-ExchangeOnline

# the sender: a shared mailbox (leave this line out if the mailbox exists)
New-Mailbox -Shared -Name "n8watch" -PrimarySmtpAddress "$from"

# the app may send, but only as this one mailbox
\$mb = Get-Mailbox "$from"
New-ServicePrincipal -AppId "$client" -ObjectId "$obj" -DisplayName "n8watch mail"
New-ManagementScope -Name "n8watch mail" -RecipientRestrictionFilter "ExternalDirectoryObjectId -eq '\$(\$mb.ExternalDirectoryObjectId)'"
New-ManagementRoleAssignment -Name "n8watch mail" -App "$obj" -Role "Application Mail.Send" -CustomResourceScope "n8watch mail"

# check: InScope must be True for the first and False for the second
Test-ServicePrincipalAuthorization -Identity "$obj" -Resource "$from" | Format-Table
Test-ServicePrincipalAuthorization -Identity "$obj" -Resource "$other" | Format-Table
P
  echo; hint "It can take up to 2 hours until Microsoft applies a new role. These settings can be saved already."
  hint "Firewall: TCP 443 from this scanner to login.microsoftonline.com and graph.microsoft.com."
  MAIL_OTHER=$other
  mail_save "$from" via microsoft365 tenant "$tenant" client "$client" certificate "$cer" key "$key" "${files[@]}"
}
mail_save() {   # mail_save SENDER key value … [-- file …]   – files: <file>.new takes the place of <file> together with the settings
  local from=$1 doms url lit f kv=(); shift
  while (( $# )) && [[ $1 != -- ]]; do kv+=("$1" "$2"); shift 2; done
  [[ ${1:-} == -- ]] && shift
  ask doms "Allowed recipient domains (comma or space)" "${from#*@}" v_domains
  ask url "Address of the console for the link in the e-mail (empty: no link)" "${HOST:+https://$HOST}" v_url0
  lit=$(python3 -I -c 'import json, sys
sys.path.insert(0, sys.argv[1])
from n8web import reports
frm, doms, url, *kv = sys.argv[2:]
m = {**dict(zip(kv[::2], kv[1::2])), "from": frm, "allowed_domains": doms.replace(",", " ").split(), "console_url": url}
m = {k: int(v) if k == "port" else v for k, v in m.items() if v != ""}
reports.mail_conf({"mail": m})
print(json.dumps(m))' "$WEBOPT" "$from" "$doms" "$url" "${kv[@]}") || { err "settings refused – nothing changed"; return 1; }
  for f in "$@"; do mv -f "$f.new" "$f" || { err "$f not written"; return 1; }; done
  yset "$WORKERCFG" .mail "$lit" && ok "$WORKERCFG"
  systemctl restart n8web-worker 2>/dev/null || true
  if yesno "Send a test e-mail now?" y; then mail_test || true; fi
  hint "Next: console → Scans → Scan profiles → choose a profile → Weekly report by e-mail."
}
mail_test() {
  local to other="" extra=()
  ask to "Send the test e-mail to" "" v_mail
  if [[ $(yget "$WORKERCFG" mail.via) == microsoft365 ]]; then
    ask other "Second mailbox that the app must not be able to send as" "${MAIL_OTHER:-}" v_mail; extra=(--other "$other")
    hint "If the app can send as it by mistake, one test e-mail goes from there to your sender mailbox, to nobody else."
  fi
  python3 -I "$WEBOPT/n8web.py" -c "$WORKERCFG" mail --to "$to" "${extra[@]}" | sed 's/^/  /' \
    || { warn "not everything passed – again later: Optional setup → mail setup → send a test e-mail"; return 1; }
}

do_first_scan() {
  title "First full scan"
  hint "Takes about an hour for ~300 hosts. The console stays empty until a scan has finished."
  local how
  if worker_installed; then choose how "How?" "queue it for the worker (runs in the background, visible on the Scans page)" "run it here and watch the output" "later"
  else choose how "How?" "run it here and watch the output" "later"; how=$((how + 1)); fi
  case $how in
    1) local u; u=$(svc_user); [[ -n $u && $u != root ]] || { err "no web user found"; return 1; }
       # the console's own queue function: same checks and the same audit entry as the Scans page
       ( cd / && runuser -u "$u" -- python3 -I -c 'import sys
sys.path.insert(0, sys.argv[1])
from n8web import config, db, jobs
cfg = config.load(sys.argv[2])
jid = jobs.queue(db.connect(cfg["db"]), cfg, "setup-wizard", "full", [], [], "first full scan (setup wizard)", {})
print(f"  job #{jid}")' "$WEBOPT" "$WEBCFG" )
       ok "queued – the worker starts it within seconds (Scans page, or journalctl -u n8web-worker -f)" ;;
    2) n8w run --profile full --force || warn "the scan ended with an error – see above" ;;
    3) info "later: console → Scans → Whole scope, or this wizard" ;;
  esac
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  1  New installation
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
new_install_core() {   # the scanner alone: core/install.sh, results folder, schedule, firewall – no worker, no console
  title "Summary"
  printf '    %-16s %s\n' "Installation" "scanner only (no web console)" "Scanner" "$CORE (config $SCOPE)" "Results" "/var/lib/n8watch (HTML report per run, weekly report)"
  echo
  yesno "Start the installation?" y || exit 0
  SVC="" HOST="" TENANT="" CLIENT=""; save_state
  do_packages 0 0
  do_core ""
  check_dc_scope
  prepare_output
  if yesno "Set up the local firewall (SSH only from your admin network)?" y; then do_firewall "22" || true; fi
  save_state
  yesno "Set up the scan schedule now?" y && { do_schedule || true; }
  yesno "Start the first full scan?" y && do_first_scan
  title "Done"
  ok "scanner installed – commands and options: $HERE/core/README.md"
  info "  run a scan       ${B}sudo python3 -I $CORE/scripts/n8watch.py --config $SCOPE run --profile full${R}"
  info "  weekly report    ${B}sudo python3 -I $CORE/scripts/n8watch.py --config $SCOPE report --days 7${R}"
  info "  reports          /var/lib/n8watch/runs/<run>/report.html · /var/lib/n8watch/reports/latest.html (root only)"
  hint "Copy a report to your workstation with scp, or add the web console later: this wizard → New installation."
  pause
}

new_install() {
  need_release
  load_state
  banner; title "New installation"
  info "Three ways to run n8watch-web:"
  echo
  info "${B}Production server${R}   the console on HTTPS behind Apache with a sign-in page – Microsoft Entra ID"
  info "                    and/or local accounts (password + authenticator app), roles viewer/analyst/operator"
  info "${B}Quick test${R}          everything on this machine, self-signed certificate, local accounts, no firewall"
  info "${B}SSH tunnel only${R}     no web server and no sign-in: the console listens on 127.0.0.1, you reach it"
  info "                    with ssh -L – for one admin on a machine nobody else logs on to"
  info "${B}Scanner only${R}        no web console: scans from the command line or by timer, HTML reports as files"
  info "                    (core/README.md) – the console can be added later with this wizard"
  local m; choose m "Which installation?" "Production server (recommended)" "Quick test on this machine" "SSH tunnel only" "Scanner only (no web console)"
  MODE=$(case $m in 1) echo prod ;; 2) echo test ;; 3) echo tunnel ;; 4) echo core ;; esac)

  # ── questions first, then the work ─────────────────────────────────────────────────────────────
  local en=0 ac=0
  if [[ $MODE == prod ]]; then
    title "Sign-in"
    info "${B}Entra ID${R}: users sign in with their Microsoft account (MFA from your tenant), roles as Entra app roles."
    info "${B}Local accounts${R}: created on the server, password + authenticator app – for people without Microsoft accounts."
    local s; choose s "Sign-in methods" "local accounts" "Microsoft Entra ID" "both"
    SIGNIN=$(case $s in 1) echo accounts ;; 2) echo entra ;; 3) echo both ;; esac)
  elif [[ $MODE == test ]]; then SIGNIN=accounts
  else SIGNIN=none; fi
  [[ $MODE == core ]] && { new_install_core; return; }
  [[ $SIGNIN == accounts || $SIGNIN == both ]] && ac=1
  [[ $SIGNIN == entra || $SIGNIN == both ]] && en=1

  if [[ $MODE != tunnel ]]; then
    title "Host name"
    hint "The console is only served under this name (not by IP). It must be in DNS and in the certificate."
    ask HOST "DNS name of this machine" "${HOST:-$([[ $MODE == test ]] && echo n8watch.test || hostname -f 2>/dev/null)}" v_fqdn
    if [[ $MODE == prod ]] && ! getent hosts "$HOST" >/dev/null; then warn "$HOST does not resolve yet – create the DNS record before the users try it"; fi
  fi

  if (( en )); then
    title "Microsoft Entra ID – app registration"
    info "Prepare this in the Entra admin center (details: docs/INSTALL.md, step 4):"
    info "  1  App registration ${B}n8watch${R}, single tenant, platform ${B}Web${R}"
    info "     redirect URIs  ${B}https://$HOST/oauth2/callback${R}  and  ${B}https://$HOST/${R}"
    info "  2  App roles (users/groups): ${B}n8watch.viewer${R}, ${B}n8watch.analyst${R}, ${B}n8watch.operator${R}"
    info "  3  API permissions: Microsoft Graph delegated openid, email, profile → grant admin consent"
    info "  4  Client secret → copy the ${B}value${R} (shown once); the setup asks for it hidden"
    info "  5  Enterprise application → assignment required = yes, give each person one role"
    if yesno "Is the app registration ready?" n; then
      ask TENANT "Directory (tenant) ID" "${TENANT:-}" v_guid
      ask CLIENT "Application (client) ID" "${CLIENT:-}" v_guid
      TENANT=${TENANT,,} CLIENT=${CLIENT,,}
    elif (( ac )); then
      warn "continuing with local accounts only – add Entra ID later (menu \"Sign-in & certificate\")"; en=0; SIGNIN=accounts
    else
      info "Prepare the app registration, then start the wizard again – or choose local accounts."; exit 0
    fi
  fi

  title "Web user"
  hint "The console and its database belong to this Linux user. Recommended: a service account without sudo and login shell."
  if [[ $MODE == test ]]; then ask SVC "Web user" "${SVC:-${SUDO_USER:-n8web}}" v_user
  else ask SVC "Web user (created if missing)" "${SVC:-n8web}" v_user; fi

  title "Summary"
  printf '    %-16s %s\n' "Installation" "$(case $MODE in prod) echo "production server";; test) echo "quick test";; tunnel) echo "SSH tunnel only";; esac)"
  [[ $MODE != tunnel ]] && printf '    %-16s %s\n' "Address" "https://$HOST"
  printf '    %-16s %s\n' "Sign-in" "$(case $SIGNIN in accounts) echo "local accounts";; entra) echo "Entra ID";; both) echo "Entra ID + local accounts";; none) echo "none (SSH tunnel)";; esac)"
  (( en )) && printf '    %-16s %s\n' "Entra tenant" "$TENANT" && printf '    %-16s %s\n' "Entra client" "$CLIENT"
  printf '    %-16s %s\n' "Web user" "$SVC"
  printf '    %-16s %s\n' "Scanner" "$CORE (config $SCOPE)"
  echo
  yesno "Start the installation?" y || exit 0
  save_state

  # ── the work ─────────────────────────────────────────────────────────────────────────────────────
  do_packages 1 "$en"
  id "$SVC" >/dev/null 2>&1 || do_service_account "$SVC"
  do_core "$SVC"
  do_worker
  if [[ $MODE == prod ]] && yesno "Harden the scope now (allowlist for the audit account, verified LDAPS – recommended)?" y; then do_harden_scope || true; fi

  if [[ $MODE == tunnel ]]; then
    do_tunnel_console "$SVC"
  else
    if [[ $MODE == test ]]; then
      install -d -o root -g root -m 700 "$TLS"
      if ! [[ -s $TLS/n8watch.key && -s $TLS/n8watch.cer ]]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$TLS/n8watch.key" -out "$TLS/n8watch.cer" \
          -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" -addext "extendedKeyUsage=serverAuth" 2>/dev/null
        chmod 600 "$TLS/n8watch.key"; ok "self-signed certificate for $HOST"
      fi
      getent hosts "$HOST" >/dev/null || { echo "127.0.0.1 $HOST" >> /etc/hosts; ok "$HOST → 127.0.0.1 in /etc/hosts"; }
    else
      do_cert "$HOST" 1
    fi
    title "HTTPS and sign-in (Apache)"
    (( en )) && hint "It asks once, hidden, for the Entra client secret – paste the VALUE."
    sso_run "$HOST" "$SVC" "$en" "$ac" "$TENANT" "$CLIENT"
    (( ac )) && do_first_account
  fi

  if [[ $MODE == prod || $MODE == tunnel ]]; then
    if yesno "Set up the local firewall (SSH$([[ $MODE == prod ]] && echo " and HTTPS") only from your admin network)?" y; then
      do_firewall "$([[ $MODE == prod ]] && echo "22, 443" || echo "22")" || true
    fi
  fi
  save_state
  yesno "Set up the scan schedule now?" "$([[ $MODE == test ]] && echo n || echo y)" && { do_schedule || true; }
  yesno "Forward the audit trail to a SIEM?" n && { do_siem || true; }
  yesno "Start the first full scan?" y && do_first_scan

  title "Done"
  case $MODE in
    prod)   ok "console: ${B}https://$HOST${R}"; hint "Acceptance checklist: docs/INSTALL.md, step 7 · status: this wizard, menu 6" ;;
    test)   ok "console: ${B}https://$HOST${R}  (accept the certificate warning once – self-signed)" ;;
    tunnel) ok "console: ${B}ssh -L 8088:127.0.0.1:8088 …${R} then http://127.0.0.1:8088" ;;
  esac
  (( en )) && hint "Entra: users need an app role, otherwise they are refused."
  hint "Logs: journalctl -u n8web-worker -u n8web-web -n 30 --no-pager"
  pause
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  2  Update / rollback
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
update_menu() {
  banner; title "Update / rollback"
  local a; choose a "What do you want to do?" "update the installation to this release ($HERE)" "roll back to a backup" "back"
  case $a in 1) do_update ;; 2) do_rollback ;; esac
}
do_update() {
  need_release
  core_installed || die "nothing installed yet – choose \"New installation\""
  if ! worker_installed; then   # scanner only
    yesno "Update the scanner in $CORE to the release in $HERE now? (configuration and results stay)" y || return 0
    cp -a "$CORE" "$CORE.bak-$STAMP"; ok "backup $CORE.bak-$STAMP"
    cp -R "$HERE/core/." "$CORE/"; chown -R root:root "$CORE" && chmod -R go-w "$CORE"
    refresh_units
    ok "$CORE updated – rollback: this menu, \"roll back to a backup\""; pause; return 0
  fi
  local u; u=$(svc_user); [[ -n $u ]] || die "web user not found (database folder)"
  info "Configuration, results and database stay as they are. Backups of $CORE and $WEBOPT are made first."
  hint "Verify the release first: sha256sum -c --ignore-missing n8watch-web.zip.SHA256SUMS"
  yesno "Update to the release in $HERE now?" y || return 0
  local sso_changed=0
  if [[ -d $WEBOPT/deploy/sso ]] && ! diff -rq "$HERE/deploy/sso" "$WEBOPT/deploy/sso" >/dev/null 2>&1; then sso_changed=1; fi
  title "Core"
  cp -a "$CORE" "$CORE.bak-$STAMP"; ok "backup $CORE.bak-$STAMP"
  cp -R "$HERE/core/." "$CORE/"
  chown -R root:root "$CORE" && chmod -R go-w "$CORE"; ok "$CORE updated (root-owned, not writable by others)"
  refresh_units
  title "Worker and console"
  ( cd "$HERE" && ./deploy/install-worker.sh "$u" )
  systemctl restart n8web-worker; wait_active n8web-worker || true
  if systemctl is-enabled --quiet n8web-web 2>/dev/null; then
    current
    if [[ $CUR_AUTH != local ]] && (( sso_changed )); then
      warn "the Apache/sign-in templates changed in this release"
      yesno "Run the HTTPS/sign-in setup again with the current settings (no secret prompt)?" y && sso_rerun_current
    fi
    systemctl restart n8web-web; wait_active n8web-web || true
  fi
  ok "update finished – rollback: this menu, \"roll back to a backup\""
  pause
}
do_rollback() {
  local bs=() b
  mapfile -t bs < <(ls -1d "$CORE".bak-* 2>/dev/null | sed "s|^$CORE.bak-||" | sort -r)
  (( ${#bs[@]} )) || { warn "no backups of $CORE found"; pause; return 0; }
  choose b "Which backup?" "${bs[@]}"
  local s=${bs[$((b - 1))]}
  warn "restores $CORE from $CORE.bak-$s$( [[ -d $WEBOPT.bak-$s ]] && echo " and $WEBOPT from $WEBOPT.bak-$s")"
  hint "install-worker.sh makes its own backups with nearly the same time stamp: ls -d $WEBOPT.bak-*"
  yesno "Roll back now?" n || return 0
  systemctl stop n8web-worker n8web-web 2>/dev/null || true
  rsync -a --delete "$CORE.bak-$s/" "$CORE/"; ok "$CORE restored"
  if [[ -d $WEBOPT.bak-$s ]]; then rsync -a --delete "$WEBOPT.bak-$s/" "$WEBOPT/"; ok "$WEBOPT restored"
  else
    local w; w=$(ls -1d "$WEBOPT".bak-* 2>/dev/null | sort -r | head -1 || true)
    [[ -n $w ]] && yesno "Also restore $WEBOPT from $w?" y && rsync -a --delete "$w/" "$WEBOPT/" && ok "$WEBOPT restored"
  fi
  systemctl start n8web-worker; systemctl is-enabled --quiet n8web-web 2>/dev/null && systemctl start n8web-web
  ok "rolled back"; pause
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  3  Local accounts
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
accounts_menu() {
  worker_installed && [[ -f $WEBCFG ]] || { banner; err "no console installed yet"; pause; return 0; }
  current
  while :; do
    banner; title "Local accounts (sign-in page)"
    [[ $CUR_ACCTS == true ]] || warn "local accounts are not switched on in the sign-in (menu \"Sign-in & certificate\" → change sign-in methods)"
    n8web user list 2>/dev/null | sed 's/^/    /' || true
    local a n r
    choose a "What do you want to do?" "add an account" "change the role of an account" \
      "reset password + authenticator (forgotten password, lost phone)" "unlock (after 5 failed sign-ins)" "remove an account" "back"
    case $a in
      1) do_first_account ;;
      2) ask n "Account" "" v_acct; choose r "New role" operator analyst viewer
         n8web user role "$n" --role "$(sed -n "${r}p" <<< $'operator\nanalyst\nviewer')" ;;
      3) ask n "Account" "" v_acct; hint "Ends the account's sessions; the old authenticator entry stops working."
         n8web user add "$n" --role "$(n8web user list | awk -v n="$n" '$1 == n {print $2}')" ;;
      4) ask n "Account" "" v_acct; n8web user unlock "$n" ;;
      5) ask n "Account" "" v_acct; yesno "Remove $n and end its sessions?" n && n8web user remove "$n" ;;
      6) return 0 ;;
    esac
    pause
  done
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  4  Sign-in and certificate
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
signin_menu() {
  current
  banner; title "Sign-in & certificate"
  printf '    %-14s %s\n' "Mode" "${CUR_AUTH:-not installed}"
  [[ -n $CUR_HOST ]] && printf '    %-14s %s\n' "Address" "https://$CUR_HOST"
  printf '    %-14s %s\n' "Entra ID" "${CUR_ENTRA:-false}" "Local accounts" "${CUR_ACCTS:-false}"
  [[ -f $TLS/n8watch.pem ]] && printf '    %-14s %s\n' "Certificate" "$(openssl x509 -in "$TLS/n8watch.pem" -noout -enddate | cut -d= -f2)"
  local a
  choose a "What do you want to do?" \
    "renew the server certificate" "new Entra client secret (after a rotation)" \
    "change the sign-in methods (Entra ID / local accounts)" "switch to SSH tunnel only (remove the web sign-in)" \
    "switch from SSH tunnel to HTTPS with sign-in" "back"
  case $a in
    1) [[ $CUR_AUTH == signin || $CUR_AUTH == entra ]] || { err "no HTTPS sign-in installed"; pause; return 0; }
       renew_cert ;;
    2) [[ $CUR_ENTRA == true ]] || { err "Entra ID is not configured"; pause; return 0; }
       hint "Create the new secret in Entra first; delete the old one there once sign-in works."
       sso_rerun_current "$CUR_SVC" --new-secret ;;
    3|5) change_signin ;;
    4) yesno "Switch off Apache and the sign-in? The console is then only reachable through an SSH tunnel." n || return 0
       do_tunnel_console "$CUR_SVC"
       systemctl disable --now apache2 >/dev/null 2>&1 || true
       hint "Delete the Entra app registration if you no longer need it; database and runs stay." ;;
    6) return 0 ;;
  esac
  pause
}
renew_cert() {
  local n="$TLS/renew"
  install -d -o root -g root -m 700 "$n"
  local how; choose how "New certificate from" "our CA (new key and request – the current certificate stays active until the new one is in)" \
    "files I already have" "self-signed (test only)"
  case $how in
    1) cert_from_ca "$CUR_HOST" "$n" ;;
    2) local k cf; ask k "Path to the private key" "" v_file; ask cf "Path to the certificate file (.cer, .crt or .pem – any encoding)" "" v_file
       cert_matches "$cf" "$k" "$CUR_HOST" || return 1
       install -m 600 "$k" "$n/n8watch.key"; install -m 644 "$cf" "$n/n8watch.cer" ;;
    3) openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$n/n8watch.key" -out "$n/n8watch.cer" \
         -subj "/CN=$CUR_HOST" -addext "subjectAltName=DNS:$CUR_HOST" -addext "extendedKeyUsage=serverAuth" 2>/dev/null ;;
  esac
  local f; for f in n8watch.key n8watch.cer n8watch.pem; do [[ -f $TLS/$f ]] && cp -a "$TLS/$f" "$TLS/$f.bak-$STAMP"; done
  install -m 600 "$n/n8watch.key" "$TLS/n8watch.key"; install -m 644 "$n/n8watch.cer" "$TLS/n8watch.cer"
  rm -rf "$n"
  sso_rerun_current
  ok "new certificate active (old files: *.bak-$STAMP in $TLS)"
}
change_signin() {
  local h=${CUR_HOST:-} u=${CUR_SVC:-} en=0 ac=0 t=${CUR_TENANT:-} cl=${CUR_CLIENT:-} s
  [[ -n $u ]] || die "no web console installed yet – add it with \"New installation\" (the scanner and its settings stay)"
  [[ -n $h ]] || ask h "DNS name of this machine" "$(hostname -f 2>/dev/null)" v_fqdn
  choose s "Sign-in methods from now on" "local accounts" "Microsoft Entra ID" "both"
  [[ $s == 1 || $s == 3 ]] && ac=1; [[ $s == 2 || $s == 3 ]] && en=1
  if (( en )); then
    hint "App registration with redirect URIs https://$h/oauth2/callback and https://$h/, app roles n8watch.viewer/analyst/operator"
    ask t "Directory (tenant) ID" "$t" v_guid; ask cl "Application (client) ID" "$cl" v_guid
    apt_install libapache2-mod-auth-openidc python3-jwt
  fi
  apt_install apache2 python3-jwt
  [[ -s $TLS/n8watch.key && -s $TLS/n8watch.cer ]] || do_cert "$h" 1
  sso_run "$h" "$u" "$en" "$ac" "${t,,}" "${cl,,}"
  load_state; HOST=$h SVC=$u TENANT=${t,,} CLIENT=${cl,,} MODE=prod
  SIGNIN=$( (( en && ac )) && echo both || { (( en )) && echo entra || echo accounts; }); save_state
  if (( ac )) && ! grep -qv "no local accounts" <<< "$(n8web user list 2>/dev/null)"; then do_first_account; fi
  ok "sign-in updated"
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  5  Optional setup
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
optional_menu() {
  while :; do
    banner; title "Optional setup"
    local a
    choose a "What do you want to set up?" \
      "scope hardening – allowlist for the audit account, verified LDAPS, network segment" \
      "scan schedule – systemd timers" "SIEM forwarding – audit trail as syslog" \
      "mail setup – Microsoft 365 or SMTP, allowed domains" \
      "local firewall – SSH/HTTPS only from the admin network" \
      "service account – move the console from a personal user to n8web" \
      "start a full scan now" "back"
    case $a in
      1) do_harden_scope || true ;;
      2) do_schedule || true ;;
      3) do_siem || true ;;
      4) do_mail || true ;;
      5) load_state; current
         do_firewall "$([[ $CUR_AUTH == local ]] && echo 22 || echo "22, 443")" && save_state || true ;;
      6) migrate_service_account || true ;;
      7) do_first_scan ;;
      8) return 0 ;;
    esac
    pause
  done
}
migrate_service_account() {
  need_release
  current
  [[ -n $CUR_SVC ]] || { err "nothing installed yet"; return 1; }
  if [[ $(getent passwd "$CUR_SVC" | cut -d: -f7) == */nologin ]]; then ok "$CUR_SVC is already a service account (no login shell)"; return 0; fi
  info "Today the console belongs to ${B}$CUR_SVC${R}. The database folder is copied to the new account (the old one stays)."
  local to; ask to "New service account" n8web v_user
  yesno "Move console and database from $CUR_SVC to $to now? (console and worker stop briefly)" y || return 0
  "$HERE/deploy/migrate-service-account.sh" --from "$CUR_SVC" --to "$to"
  ( cd "$HERE" && ./deploy/install-worker.sh "$to" )
  systemctl enable --now n8web-worker >/dev/null 2>&1; wait_active n8web-worker || true
  if [[ $CUR_AUTH == local ]]; then do_tunnel_console "$to"
  elif [[ -n $CUR_AUTH ]]; then sso_rerun_current "$to"; fi
  load_state; SVC=$to; save_state
  ok "moved – the old folder $(dbdir "$CUR_SVC") stays; delete it yourself once everything works"
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  6  Status and checks
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
st() { printf '    %-26s %s\n' "$1" "$2"; }
state_of() { local s; s=$(systemctl is-active "$1" 2>/dev/null || true); [[ $s == active ]] && c '38;5;79' "● active" || c '38;5;203' "○ ${s:-not installed}"; }
status_menu() {
  while :; do
    current
    banner; title "Status"
    st "Scanner (core)" "$(core_installed && c '38;5;79' "● $CORE" || c '38;5;203' "○ not installed")"
    st "Worker" "$(state_of n8web-worker)"
    st "Console" "$(state_of n8web-web)"
    [[ $CUR_AUTH != local ]] && st "Apache" "$(state_of apache2)"
    st "Firewall (nftables)" "$(state_of nftables)"
    st "Mode" "$(case $CUR_AUTH in local) echo "SSH tunnel, no sign-in";; signin|entra) echo "HTTPS + sign-in";; *) echo "–";; esac)"
    [[ -n $CUR_HOST && $CUR_AUTH != local ]] && st "Address" "https://$CUR_HOST"
    [[ $CUR_AUTH != local && -n $CUR_AUTH ]] && st "Sign-in" "Entra ID: ${CUR_ENTRA:-false} · local accounts: ${CUR_ACCTS:-false}"
    st "Web user" "${CUR_SVC:-–}"
    [[ -f $TLS/n8watch.pem ]] && st "Certificate valid until" "$(openssl x509 -in "$TLS/n8watch.pem" -noout -enddate | cut -d= -f2)"
    st "Scan timers" "$(systemctl list-timers 'n8watch-*' --no-legend 2>/dev/null | wc -l) active"
    if core_installed; then
      local od; od=$(yget "$SCOPE" output_dir); [[ -d $od/runs ]] && st "Latest run" "$(ls -1 "$od/runs" 2>/dev/null | tail -1)"
    fi
    if [[ -n $CUR_HOST && $CUR_AUTH != local && $CUR_AUTH != "" ]]; then
      local code; code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$CUR_HOST:443:127.0.0.1" "https://$CUR_HOST/" 2>/dev/null || true)
      st "HTTPS answer" "$([[ $code == 303 ]] && c '38;5;79' "303 → sign-in page (ok)" || c '38;5;203' "${code:-no answer} (expected 303)")"
    fi
    if [[ $CUR_ENTRA == true ]]; then
      local ec; ec=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "https://login.microsoftonline.com/$CUR_TENANT/discovery/v2.0/keys" || true)
      st "Entra reachable" "$([[ $ec == 200 ]] && c '38;5;79' "yes" || c '38;5;203' "no ($ec) – outbound HTTPS to login.microsoftonline.com?")"
    fi
    local a
    choose a "Checks" "test the audit account (exactly one logon at the DC)" "preflight (tools, configuration, reachability)" \
      "security tests (core and console – for audit evidence)" "show recent logs" "refresh" "back"
    case $a in
      1) n8w check-creds || true ;;
      2) n8w preflight || true ;;
      3) python3 -I "$CORE/tests/security_test.py" --tester independent --json "/root/security-results-$STAMP.json" || true
         need_release; ( cd "$HERE" && python3 -I -B tests/security_test.py --n8watch "$CORE" ) || true
         hint "JSON result: /root/security-results-$STAMP.json · integration test with real targets: docs/INSTALL.md, step 7" ;;
      4) journalctl -u n8web-worker -u n8web-web -n 40 --no-pager || true
         [[ -f /var/log/apache2/error.log ]] && { echo; tail -15 /var/log/apache2/error.log; } || true ;;
      5) continue ;;
      6) return 0 ;;
    esac
    pause
  done
}

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
[[ $EUID -eq 0 ]] || { echo "Please run with sudo: sudo ./setup.sh"; exit 1; }
command -v apt-get >/dev/null && [[ -d /run/systemd/system ]] || { echo "This wizard needs a Debian/Kali system with apt and systemd."; exit 1; }
command -v python3 >/dev/null && python3 -I -c 'import yaml' 2>/dev/null || apt_install python3 python3-yaml

while :; do
  banner
  current
  if core_installed && ! worker_installed; then
    info "Installed: scanner $(c '38;5;79' ✔)  · scanner only, no web console"
  elif core_installed; then
    info "Installed: scanner $(c '38;5;79' ✔)  worker $(systemctl is-active --quiet n8web-worker && c '38;5;79' ✔ || c '38;5;203' ✘)  console $(systemctl is-active --quiet n8web-web && c '38;5;79' ✔ || c '38;5;203' ✘)$([[ -n $CUR_HOST && $CUR_AUTH != local ]] && echo "  · https://$CUR_HOST")"
  else
    info "Nothing installed yet – start with ${B}1${R}."
  fi
  choose MAIN "Main menu" \
    "New installation (guided) – production server, quick test, SSH tunnel or scanner only" \
    "Update to this release / roll back" \
    "Local accounts – add, role, reset, unlock, remove" \
    "Sign-in & certificate – renew certificate, Entra secret, sign-in methods" \
    "Optional setup – scope hardening, schedule, SIEM, mail setup, firewall, service account, scan" \
    "Status & checks" \
    "Exit"
  case $MAIN in
    1) new_install ;;
    2) update_menu ;;
    3) accounts_menu ;;
    4) signin_menu ;;
    5) optional_menu ;;
    6) status_menu ;;
    7) echo; exit 0 ;;
  esac
done
