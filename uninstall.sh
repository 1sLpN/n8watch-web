#!/usr/bin/env bash
# n8watch-web – interactive uninstall
#
#   sudo ./uninstall.sh            guided removal (shows the plan first, asks before anything is deleted)
#   sudo ./uninstall.sh --dry-run  only show what is installed and what would be removed
#
# Removes what setup.sh and the installers in deploy/ (install-core-worker.sh, install-worker.sh, install-sso.sh),
# core/install.sh and n8watch install-schedule
# put on the system: services and timers, code in /opt, configuration in /etc, the Apache site, results, database,
# secrets (shredded) and – if you want – the service account, firewall rules and packages.
# Results and the audit trail can be saved to an archive first.
set -Eeuo pipefail

DRY=0
[[ ${1:-} == --dry-run ]] && DRY=1
[[ ${1:-} == -h || ${1:-} == --help ]] && { sed -n '2,11p' "$0"; exit 0; }

STAMP=$(date +%Y%m%d-%H%M%S)
ETCWEB=/etc/n8watch-web

# ── look and feel (same as setup.sh) ──────────────────────────────────────────────────────────────────
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then E=$'\e['; R="${E}0m"; B="${E}1m"; D="${E}2m"; YE="${E}38;5;229m"; CY="${E}38;5;51m"
else E="" R="" B="" D="" YE="" CY=""; fi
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
  fi
  echo
  printf '  %s%s%s\n' "$B" "Uninstall$( (( DRY )) && echo " · dry run, nothing is changed")" "$R"
  local w=$cols; (( w > 100 )) && w=100; c 2 "$(printf '─%.0s' $(seq 1 "$w"))"; echo
}
title() { echo; printf '%s%s▌ %s%s\n' "$B" "$CY" "$*" "$R"; }
info()  { printf '  %s\n' "$*"; }
hint()  { printf '  %s\n' "$(c 2 "$*")"; }
ok()    { printf '  %s %s\n' "$(c '38;5;79' '✔')" "$*"; }
warn()  { printf '  %s %s\n' "$(c '38;5;215' '!')" "$*"; }
err()   { printf '  %s %s\n' "$(c '38;5;203' '✘')" "$*"; }
yesno() {
  local a d=${2:-n} h="y/N"; [[ $d == y ]] && h="Y/n"
  while :; do read -r -p "  ${YE}?${R} $1 ${D}[$h]${R}: " a || exit 1; a=${a:-$d}
    case ${a,,} in y|yes) return 0 ;; n|no) return 1 ;; esac; done
}
choose() {
  local __v=$1 __q=$2 __a __i=1 __o; shift 2
  echo; printf '  %s%s%s\n' "$B" "$__q" "$R"
  for __o in "$@"; do printf '    %s  %s\n' "$(c '38;5;51' "$__i)")" "$__o"; __i=$((__i + 1)); done
  while :; do read -r -p "  ${YE}?${R} Choose 1-$# : " __a || exit 1
    [[ $__a =~ ^[0-9]+$ ]] && (( __a >= 1 && __a <= $# )) && { printf -v "$__v" '%s' "$__a"; return 0; }; done
}
trap 'err "stopped at line $LINENO: $BASH_COMMAND"' ERR

# run: show in a dry run, execute otherwise
run()  { if (( DRY )); then printf '    %s\n' "$(c 2 "would run: $*")"; else "$@"; fi; }
runq() { if (( DRY )); then printf '    %s\n' "$(c 2 "would run: $*")"; else "$@" >/dev/null 2>&1; fi; }
# shred files with secrets before deleting them (best effort on SSD/journaling file systems – see the note at the end)
# no folder on the way to a path is a link, except links of root: the web user owns its database folder and could
# point it anywhere
own_path() { local d; d=$(dirname -- "$1"); while [[ $d != / && $d != . ]]; do
    if [[ -L $d && $(stat -c %u -- "$d") != 0 ]]; then warn "$1 left alone: $d is a symlink"; return 1; fi; d=$(dirname -- "$d"); done; }
shred_rm() { local f; for f in "$@"; do [[ -f $f || -L $f ]] || continue; own_path "$f" || continue
  if [[ -L $f ]]; then rm_path "$f"; continue; fi        # only the link, never what it points to
  if (( DRY )); then printf '    %s\n' "$(c 2 "would shred: $f")"
  else shred -u -z -n 1 "$f" 2>/dev/null || rm -f "$f"; ok "shredded $f"; fi; done; }
rm_path() { local p; for p in "$@"; do [[ -e $p || -L $p ]] || continue; own_path "$p" || continue; if (( DRY )); then printf '    %s\n' "$(c 2 "would remove: $p")"
  else rm -rf --one-file-system -- "$p"; ok "removed $p"; fi; done; }
size() { du -sh "$1" 2>/dev/null | cut -f1; }
yget() { python3 -I -c 'import sys,yaml
c = yaml.safe_load(open(sys.argv[1])) or {}
for k in sys.argv[2].split("."):
    c = c.get(k) if isinstance(c, dict) else None
print("" if c is None else c)' "$1" "$2" 2>/dev/null || true; }

[[ $EUID -eq 0 ]] || { echo "Please run with sudo: sudo ./uninstall.sh"; exit 1; }

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  What is installed?
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
banner
SVC="" DBD="" HOST="" MODE=""
for f in "$ETCWEB/worker.yaml" "$ETCWEB/web.yaml"; do
  [[ -z $DBD && -f $f ]] && { d=$(yget "$f" db); [[ -n $d ]] && DBD=$(dirname "$d"); }
done
SVC=$(sed -n 's/^User=//p' /etc/systemd/system/n8web-web.service 2>/dev/null | head -1 || true)     # written by the setup, root only
if [[ -f $ETCWEB/setup.env && $(stat -c %u "$ETCWEB/setup.env") == 0 ]]; then
  # shellcheck disable=SC1091
  MODE=$(. "$ETCWEB/setup.env"; echo "${MODE:-}"); HOST=$(. "$ETCWEB/setup.env"; echo "${HOST:-}")
  [[ -z $SVC ]] && SVC=$(. "$ETCWEB/setup.env"; echo "${SVC:-}")
fi
[[ -z $SVC && -n $DBD && -d $DBD && ! -L $DBD ]] && SVC=$(stat -c %U "$DBD")
[[ $SVC == root || $SVC == UNKNOWN ]] && SVC=""
[[ -z $HOST && -f $ETCWEB/web.yaml ]] && HOST=$(python3 -I -c 'import sys,yaml; print(((yaml.safe_load(open(sys.argv[1])) or {}).get("allowed_hosts") or [""])[0])' "$ETCWEB/web.yaml" 2>/dev/null || true)
[[ -z $DBD && -n $SVC ]] && DBD="$(getent passwd "$SVC" | cut -d: -f6)/.local/share/n8watch-web"
OUT=$( [[ -f /etc/n8watch/scope.yaml ]] && yget /etc/n8watch/scope.yaml output_dir || true ); OUT=${OUT:-/var/lib/n8watch}
LOGD=$( [[ -f /etc/n8watch/scope.yaml ]] && yget /etc/n8watch/scope.yaml paths.log || true ); LOGD=${LOGD:-/var/log/n8watch}

UNITS=()
for u in n8web-web.service n8web-worker.service; do [[ -f /etc/systemd/system/$u ]] && UNITS+=("$u"); done
while IFS= read -r u; do UNITS+=("$(basename "$u")"); done < <(ls -1 /etc/systemd/system/n8watch-*.service /etc/systemd/system/n8watch-*.timer 2>/dev/null || true)
SCOPES=$(systemctl list-units --plain --no-legend --all 'n8web-job-*.scope' 2>/dev/null | awk '{print $1}' || true)

title "Found on this machine"
row() { printf '    %-30s %s\n' "$1" "$2"; }
row "Services and timers" "${UNITS[*]:-none}"
[[ -n $SCOPES ]] && row "Running scan jobs" "$(echo "$SCOPES" | tr '\n' ' ')"
for p in /opt/n8watch /opt/n8watch-web /opt/n8watch-tools /opt/RelayInformer; do [[ -d $p ]] && row "$p" "$(size "$p")"; done
n_bak=$(ls -1d /opt/n8watch.bak-* /opt/n8watch-web.bak-* 2>/dev/null | wc -l || true)
(( n_bak )) && row "Backups in /opt" "$n_bak folders (*.bak-*)"
for p in /etc/n8watch "$ETCWEB" /etc/nightwatch; do [[ -d $p ]] && row "$p" "configuration$( [[ -f $p/creds.env ]] && echo ", audit password")$( [[ -d $p/tls ]] && echo ", TLS key")$( [[ -d $p/sso ]] && echo ", Entra secret")"; done
[[ -d $OUT ]] && row "Results $OUT" "$(size "$OUT")"
[[ -d /var/lib/nightwatch ]] && row "Results /var/lib/nightwatch" "$(size /var/lib/nightwatch) (old name)"
[[ -n $DBD && -d $DBD ]] && row "Database $DBD" "$(size "$DBD") – runs, marks, audit, local accounts, archive"
[[ -d $LOGD ]] && row "Logs $LOGD" "$(size "$LOGD")"
[[ -f /etc/apache2/sites-available/n8watch.conf ]] && row "Apache site" "n8watch.conf$( [[ -e /etc/apache2/sites-enabled/n8watch.conf ]] && echo " (enabled)")"
[[ -n $SVC ]] && row "Web user" "$SVC ($(getent passwd "$SVC" | cut -d: -f7))"
grep -qs "written by setup.sh" /etc/nftables.conf && row "Firewall" "/etc/nftables.conf written by setup.sh"
[[ $MODE == test && -n $HOST ]] && grep -qsE "^127\.0\.0\.1[[:space:]]+$HOST\$" /etc/hosts && row "/etc/hosts" "127.0.0.1 $HOST (quick test)"

if [[ ${#UNITS[@]} -eq 0 && ! -d /opt/n8watch && ! -d /opt/n8watch-web && ! -d /etc/n8watch && ! -d $ETCWEB ]]; then
  echo; ok "n8watch-web is not installed here – nothing to do"; exit 0
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  What should go?
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
choose HOW "How much do you want to remove?" \
  "everything – but save results, database and audit trail to an archive first (recommended)" \
  "everything including all data – nothing is kept" \
  "let me decide step by step" \
  "cancel"
(( HOW == 4 )) && exit 0
K_ARCHIVE=0 K_CODE=1 K_CONF=1 K_DATA=1 K_APACHE=1 K_USER=1 K_FW=0 K_PKG=0 K_RI=1
case $HOW in
  1) K_ARCHIVE=1 ;;
  2) : ;;
  3) title "Step by step"
     yesno "Save results, database and audit trail to an archive first?" y && K_ARCHIVE=1 || K_ARCHIVE=0
     yesno "Remove code and tools in /opt (n8watch, n8watch-web, backups)?" y && K_CODE=1 || K_CODE=0
     [[ -d /opt/RelayInformer ]] && { yesno "Also remove /opt/RelayInformer (only if nothing else uses it)?" y && K_RI=1 || K_RI=0; }
     yesno "Remove configuration and secrets in /etc (audit password, TLS key, Entra secret)?" y && K_CONF=1 || K_CONF=0
     yesno "Remove results, database, logs (local accounts are in the database folder too)?" y && K_DATA=1 || K_DATA=0
     [[ -f /etc/apache2/sites-available/n8watch.conf ]] && { yesno "Remove the Apache site and restore Apache's defaults?" y && K_APACHE=1 || K_APACHE=0; }
     [[ -n $SVC ]] && { yesno "Remove the service account $SVC (only if it is a service account without login)?" y && K_USER=1 || K_USER=0; } ;;
esac
grep -qs "written by setup.sh" /etc/nftables.conf && { yesno "Restore the firewall rules from before setup.sh? (No = keep the current rules)" n && K_FW=1 || K_FW=0; }
yesno "Also remove the packages installed for n8watch (nmap, NetExec, certipy, Apache …)? Other software may need them." n && K_PKG=1

ARCHIVE=/root/n8watch-archive-$STAMP.tar.gz
title "Plan"
(( K_ARCHIVE )) && info "• archive results, database, audit trail and configuration (without secrets) → $ARCHIVE"
info "• stop and disable services, timers and running scan jobs; remove their unit files"
(( K_APACHE )) && [[ -f /etc/apache2/sites-available/n8watch.conf ]] && info "• Apache: remove site n8watch, re-enable the default site and modules the setup switched off"
(( K_CODE )) && info "• remove /opt/n8watch, /opt/n8watch-web, /opt/n8watch-tools$( (( K_RI )) && [[ -d /opt/RelayInformer ]] && echo ", /opt/RelayInformer") and the *.bak-* backups"
(( K_CONF )) && info "• shred secrets (audit password, TLS key, Entra secret, local accounts), remove /etc/n8watch and $ETCWEB"
(( K_DATA )) && info "• remove results ($OUT), database folder${DBD:+ ($DBD)}, logs ($LOGD), runtime (/run/n8watch)"
(( K_USER )) && [[ -n $SVC ]] && info "• remove the service account $SVC (personal accounts are never removed)"
(( K_FW )) && info "• restore the previous firewall rules"
(( K_PKG )) && info "• apt remove the n8watch packages"
[[ $MODE == test && -n $HOST ]] && info "• remove the /etc/hosts line for $HOST"
if (( DRY )); then echo; hint "Dry run – the commands follow; nothing is changed."
else
  echo; warn "This cannot be undone$( (( K_ARCHIVE )) && echo " (except from the archive)")."
  read -r -p "  ${YE}?${R} Type ${B}uninstall${R} to start: " a || exit 1
  [[ $a == uninstall ]] || { info "cancelled – nothing changed"; exit 0; }
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  1  Archive
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if (( K_ARCHIVE )); then
  title "Archive"
  runq systemctl stop n8web-worker n8web-web || true             # consistent database copy
  ITEMS=()
  for p in "$OUT" /var/lib/nightwatch "$DBD" "$LOGD" /etc/n8watch "$ETCWEB"; do [[ -n $p && -e $p ]] && ITEMS+=("${p#/}"); done
  EXCL=(--exclude='creds.env*' --exclude='*.key' --exclude='*.key.bak-*' --exclude='*.key.new' --exclude='oidc-secrets.conf*' --exclude='accounts.json*'
        --exclude='siem-spool.jsonl' --exclude='mail-password*' --exclude='renew' --exclude='*.lock')
  if (( DRY )); then hint "would write $ARCHIVE from: ${ITEMS[*]/#//} (without passwords, keys, secrets, local accounts)"
  else
    ( umask 077; tar -C / "${EXCL[@]}" -czf "$ARCHIVE" "${ITEMS[@]}" )
    chmod 600 "$ARCHIVE"
    ok "$ARCHIVE ($(size "$ARCHIVE"), root only)"
    hint "It holds host lists and findings of your network – store it like other sensitive audit records."
  fi
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  2  Services, timers, scan jobs
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
title "Services and timers"
for u in "${UNITS[@]}"; do runq systemctl disable --now "$u" || true; done
# only now, with the worker stopped, no further job can start
SCOPES=$(systemctl list-units --plain --no-legend --all 'n8web-job-*.scope' 2>/dev/null | awk '{print $1}' || true)
for s in $SCOPES; do run systemctl stop "$s" || true; done
for u in "${UNITS[@]}"; do rm_path "/etc/systemd/system/$u"; done
run systemctl daemon-reload || true
runq systemctl reset-failed 'n8web-*' 'n8watch-*' || true
(( DRY )) || ok "services and timers stopped and removed"

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  3  Apache
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if (( K_APACHE )) && [[ -f /etc/apache2/sites-available/n8watch.conf ]]; then
  title "Apache"
  [[ -e /etc/apache2/sites-enabled/n8watch.conf ]] && run a2dissite -q n8watch
  rm_path /etc/apache2/sites-available/n8watch.conf
  others=$(find /etc/apache2/sites-enabled -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
  if (( others == 0 )); then
    # the setup switched these off (AP-06); give Apache its default state back
    for m in autoindex status negotiation deflate filter auth_basic authn_file access_compat env setenvif; do
      [[ -e /etc/apache2/mods-available/$m.load && ! -e /etc/apache2/mods-enabled/$m.load ]] && runq a2enmod -q "$m"
    done
    [[ -e /etc/apache2/mods-enabled/auth_openidc.load ]] && runq a2dismod -q -f auth_openidc
    [[ -e /etc/apache2/sites-available/000-default.conf ]] && runq a2ensite -q 000-default
    if yesno "Apache serves nothing else now. Stop and disable it?" y; then runq systemctl disable --now apache2 || true
    else run systemctl restart apache2 || true; fi
  else
    warn "other Apache sites are enabled – modules and the default site left as they are"
    run systemctl reload apache2 || true
  fi
  (( DRY )) || ok "Apache site removed"
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  4  Code and tools
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if (( K_CODE )); then
  title "Code and tools"
  rm_path /opt/n8watch /opt/n8watch-web /opt/n8watch-tools
  for p in /opt/n8watch.bak-* /opt/n8watch-web.bak-* /opt/.relayinformer-build.*; do rm_path "$p"; done
  (( K_RI )) && rm_path /opt/RelayInformer
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  5  Secrets and configuration
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if (( K_CONF )); then
  title "Secrets and configuration"
  shred_rm /etc/n8watch/creds.env /etc/n8watch/creds.env.* /etc/nightwatch/creds.env
  shred_rm "$ETCWEB"/tls/*.key "$ETCWEB"/tls/*.key.bak-* "$ETCWEB"/tls/renew/*.key "$ETCWEB"/sso/oidc-secrets.conf "$ETCWEB"/sso/*.new "$ETCWEB"/mail-password "$ETCWEB"/mail-password.new \
    "$ETCWEB"/mail-m365.key "$ETCWEB"/mail-m365.key.new
  rm_path /etc/n8watch /etc/nightwatch "$ETCWEB"
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  6  Data
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if (( K_DATA )); then
  title "Results, database, logs"
  [[ -n $DBD ]] && shred_rm "$DBD"/accounts.json "$DBD"/accounts.json.*
  rm_path "$OUT" /var/lib/nightwatch "$LOGD" /run/n8watch
  [[ -n $DBD && $DBD == */.local/share/n8watch-web ]] && rm_path "$DBD"
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  7  Service account
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if (( K_USER )) && [[ -n $SVC ]] && id "$SVC" >/dev/null 2>&1; then
  title "Service account $SVC"
  shell=$(getent passwd "$SVC" | cut -d: -f7); uid=$(id -u "$SVC")
  if [[ $shell == */nologin || $shell == */false ]] && (( uid < 1000 )); then
    home=$(getent passwd "$SVC" | cut -d: -f6)
    if pgrep -u "$SVC" >/dev/null 2>&1 && (( ! DRY )); then warn "processes of $SVC still running – stop them first; account kept"
    elif (( K_DATA )); then run userdel -r "$SVC" 2>/dev/null || run userdel "$SVC"; (( DRY )) || ok "$SVC and its home removed"
    else run userdel "$SVC"; (( DRY )) || ok "$SVC removed – its home $home with the database is kept"; fi
  else
    info "$SVC is a personal account (shell $shell) – kept; only its n8watch-web folder was handled above"
  fi
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  8  Firewall, /etc/hosts, packages
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
if (( K_FW )); then
  title "Firewall"
  prev=$(ls -1t /etc/nftables.conf.bak-* 2>/dev/null | head -1 || true)
  if [[ -n $prev ]]; then
    run cp -a "$prev" /etc/nftables.conf
    run nft -f /etc/nftables.conf
    (( DRY )) || ok "rules from $prev restored"
  else
    warn "no backup from before setup.sh found – the rules stay (edit /etc/nftables.conf yourself)"
  fi
fi
if [[ $MODE == test && -n $HOST ]] && grep -qsE "^127\.0\.0\.1[[:space:]]+$HOST\$" /etc/hosts; then
  title "/etc/hosts"
  run sed -i.bak-"$STAMP" -E "/^127\.0\.0\.1[[:space:]]+${HOST//./\\.}\$/d" /etc/hosts
  (( DRY )) || ok "line for $HOST removed"
fi
if (( K_PKG )); then
  title "Packages"
  PKGS=(nmap netexec certipy-ad onesixtyone smbclient python3-impacket python3-ldap3 qrencode
        libapache2-mod-auth-openidc python3-fastapi python3-uvicorn python3-httpx python3-jwt apache2)
  installed=(); for p in "${PKGS[@]}"; do dpkg -s "$p" >/dev/null 2>&1 && installed+=("$p"); done
  if (( ${#installed[@]} )); then
    info "${installed[*]}"
    hint "kept on purpose: python3, python3-yaml, python3-jinja2, openssl, curl, git, pipx, nftables (common system tools)"
    yesno "Remove these packages now?" n && run env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a APT_LISTCHANGES_FRONTEND=none \
      apt-get remove -y -o DPkg::Lock::Timeout=300 "${installed[@]}" </dev/null
    hint "Afterwards, if you like: sudo apt autoremove"
  else ok "none of them installed"; fi
fi

# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
#  Done – what only you can do
# ─────────────────────────────────────────────────────────────────────────────────────────────────────────
title "$( (( DRY )) && echo "Dry run finished – nothing changed" || echo "Uninstalled")"
(( K_ARCHIVE && ! DRY )) && ok "archive: $ARCHIVE"
info "Outside this machine, if you no longer need them:"
info "  • ${B}audit account${R} in Active Directory: disable it or change its password (it was stored on this machine)"
[[ -n $HOST ]] && info "  • ${B}server certificate${R} for $HOST: revoke it at your CA; remove the DNS record"
info "  • ${B}Entra ID${R}: delete the client secret and the app registration n8watch (if you used Microsoft sign-in)"
info "  • ${B}mail setup${R}: with Microsoft 365 delete the app registration n8watch mail (and its role in Exchange Online), with SMTP the"
info "    sign-in at the mail server"
info "  • ${B}SIEM / IPS${R}: remove the scanner IP from the known scanners and the syslog source list"
info "  • ${B}firewall${R} rules for this machine on your network firewall"
hint "Shredding cannot guarantee removal on SSDs, thin-provisioned or snapshotted disks – for a VM the safest"
hint "end is to delete the whole disk (and its snapshots/backups)."
hint "NetExec keeps its own database in ~/.nxc of whoever ran it by hand – check /root/.nxc if you did."
