#!/usr/bin/env bash
# n8watch – interactive setup on Kali/Debian
#   sudo ./install.sh
# Asks for everything, installs packages, creates configuration and credentials, checks at the end.
# Existing files are never overwritten without asking; they are backed up before replacing (*.bak-<date>).
# A schedule (timer) is only set up on explicit request.
set -euo pipefail

NW_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF_DIR=/etc/n8watch
CONF="$CONF_DIR/scope.yaml"
CREDS="$CONF_DIR/creds.env"
OUT=/var/lib/n8watch
STAMP="$(date +%Y%m%d-%H%M%S)"

c_ok=$'\e[32m'; c_warn=$'\e[33m'; c_err=$'\e[31m'; c_h=$'\e[36m'; c_0=$'\e[0m'
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s[+]%s %s\n' "$c_ok" "$c_0" "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_warn" "$c_0" "$*"; }
err()  { printf '%s[-]%s %s\n' "$c_err" "$c_0" "$*"; }
head_() { printf '\n%s── %s%s\n' "$c_h" "$*" "$c_0"; }

# ask VAR "question" "default"  – Enter takes the default
ask() {
  local __var=$1 __q=$2 __def=${3:-} __a
  if [[ -n $__def ]]; then read -r -p "$__q [$__def]: " __a || true; else read -r -p "$__q: " __a || true; fi
  printf -v "$__var" '%s' "${__a:-$__def}"
}
# yesno "question" y|n  – returns 0 = yes
yesno() {
  local __a __def=${2:-n} __hint
  [[ $__def == y ]] && __hint="Y/n" || __hint="y/N"
  read -r -p "$1 [$__hint]: " __a || true
  __a=${__a:-$__def}
  [[ ${__a,,} == j* || ${__a,,} == y* ]]
}
valid_ip()  { python3 -I -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$1" 2>/dev/null; }
valid_net() { python3 -I -c 'import ipaddress,sys; [ipaddress.ip_network(n.strip(), strict=False) for n in sys.argv[1].split(",") if n.strip()]' "$1" 2>/dev/null; }
backup()    { cp -p "$1" "$1.bak-$STAMP" && ok "backup: $1.bak-$STAMP"; }

# ─────────────────────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then err "Please run with sudo: sudo $0"; exit 1; fi
say "n8watch – setup"
say "Tool folder: $NW_DIR"
say "Configuration: $CONF_DIR   Results: $OUT"
say "Enter takes the value in [brackets]."

# ── 1 Packages ───────────────────────────────────────────────────────────────
head_ "1/9 Packages"
PKGS=(nmap netexec certipy-ad onesixtyone smbclient python3-impacket python3-ldap3 python3-yaml pipx git)
MISSING=()
for p in "${PKGS[@]}"; do dpkg -s "$p" >/dev/null 2>&1 || MISSING+=("$p"); done
if ((${#MISSING[@]})); then
  say "Missing: ${MISSING[*]}"
  if yesno "Install them with apt now?" y; then
    apt-get update -qq && apt-get install -y "${MISSING[@]}"
    ok "packages installed"
  else
    warn "skipped – missing tools lead to \"Not checked\" in the report"
  fi
else
  ok "all packages present"
fi

# ── 2 Protected install location ─────────────────────────────────────────────
head_ "2/9 Protected install location"
say "The scans run as root. Root must only run code that no other user can change – including every"
say "folder above it. A folder in your home (e.g. ~/tools/n8watch) does not meet that: your user owns"
say "the parent folders and could swap the code. The timers and the web console worker refuse to start then."
OPT_DIR=/opt/n8watch
chmod +x "$NW_DIR/scripts/n8watch.py" "$NW_DIR/tests/selftest.py" "$NW_DIR/install.sh" 2>/dev/null || true
if [[ $NW_DIR == "$OPT_DIR" ]]; then
  chown -R root:root "$NW_DIR" && chmod -R go-w "$NW_DIR"
  ok "$NW_DIR is owned by root"
elif yesno "Copy n8watch to $OPT_DIR (root-owned) and use it from there (recommended)?" y; then
  if [[ -e $OPT_DIR && ! -d $OPT_DIR/scripts ]]; then
    err "$OPT_DIR exists but is not an n8watch folder – nothing changed"; exit 1
  fi
  [[ -d $OPT_DIR ]] && cp -a "$OPT_DIR" "$OPT_DIR.bak-$STAMP" && ok "backup: $OPT_DIR.bak-$STAMP"
  install -d -o root -g root -m 755 "$OPT_DIR"
  # copy (incl. .git, so "sudo git -C /opt/n8watch pull" updates it); no bytecode from the old place
  tar -C "$NW_DIR" --exclude='__pycache__' --exclude='*.pyc' -cf - . | tar -C "$OPT_DIR" --no-same-owner -xf -
  chown -R root:root "$OPT_DIR" && chmod -R go-w "$OPT_DIR"
  NW_DIR="$OPT_DIR"
  ok "installed to $OPT_DIR – updates: sudo git -C $OPT_DIR pull   (your copy in the home folder is not used by root any more)"
else
  warn "kept in $NW_DIR – fine for manual runs; timers and the web console worker will refuse to start"
fi
P="$NW_DIR"; while [[ $P != / ]]; do
  o=$(stat -c %u "$P"); m=$(stat -c %a "$P"); bad=""
  [[ $o != 0 ]] && bad="owner uid $o"
  if [[ -z $bad && ! -k $P ]] && (( 8#$m & 8#022 )); then bad="mode $m"; fi
  [[ -n $bad ]] && warn "not protected: $P ($bad)"
  P=$(dirname "$P")
done

# ── 3 RelayInformer (MSSQL EPA) ──────────────────────────────────────────────
# Supply chain: nothing downloaded is run as root unverified.
#  - uv: one wheel, pinned version + SHA-256 (references/tool-pins.yaml), installed with pip --require-hashes
#  - RelayInformer: cloned and built as the unprivileged user "nobody"; commit, git tree and the hashes of uv.lock and
#    pyproject.toml must match the pins; its Python packages come from uv.lock (uv checks their hashes)
#  - only after all checks the folder is handed to root (root-owned, not writable by others)
head_ "3/9 RelayInformer for the MSSQL EPA check"
RI_DIR=""
EPA_ON=false
pin() { python3 -I -c "import yaml,sys; d=yaml.safe_load(open(sys.argv[1])); [d:=d[k] for k in sys.argv[2:]]; print(d)" \
        "$NW_DIR/references/tool-pins.yaml" "$@"; }
if yesno "Install RelayInformer (needed for NWATCH-047 MSSQL EPA)?" y; then
  RI_REPO=$(pin relayinformer repo); RI_COMMIT=$(pin relayinformer commit); RI_TREE=$(pin relayinformer tree)
  ask RI_BASE "Target folder" "/opt/RelayInformer"
  if [[ -e $RI_BASE ]]; then
    mv "$RI_BASE" "$RI_BASE.bak-$STAMP" && ok "existing folder kept as $RI_BASE.bak-$STAMP"
  fi
  # uv, verified by hash
  UVV=$(pin uv version); ARCH=$(uname -m); UVH=$(pin uv sha256 "$ARCH" 2>/dev/null || true)
  [[ -n $UVH ]] || { err "no pinned uv hash for $ARCH – RelayInformer skipped"; RI_BASE=""; }
  if [[ -n $RI_BASE ]]; then
    UVENV=/opt/n8watch-tools/uv
    install -d -o root -g root -m 755 /opt/n8watch-tools
    python3 -I -m venv --clear "$UVENV"
    printf 'uv==%s --hash=sha256:%s\n' "$UVV" "$UVH" > "$UVENV/requirements.txt"
    "$UVENV/bin/pip" install -q --require-hashes --only-binary :all: --no-deps -r "$UVENV/requirements.txt"
    chown -R root:root "$UVENV" && chmod -R go-w "$UVENV"
    UV="$UVENV/bin/uv"; ok "uv $UVV installed (hash verified)"
    # clone + build as nobody in a folder only nobody can write, then verify, then hand over to root
    BUILD=$(mktemp -d /opt/.relayinformer-build.XXXXXX); chmod 755 "$BUILD"
    install -d -o nobody -g nogroup -m 700 "$BUILD/src" "$BUILD/home"
    asnobody() { runuser -u nobody -- env -i HOME="$BUILD/home" PATH=/usr/bin:/bin UV_CACHE_DIR="$BUILD/home/uv-cache" \
                 UV_PYTHON_DOWNLOADS=never UV_NATIVE_TLS=1 GIT_CONFIG_NOSYSTEM=1 ${https_proxy:+https_proxy=$https_proxy} \
                 ${http_proxy:+http_proxy=$http_proxy} ${no_proxy:+no_proxy=$no_proxy} "$@"; }
    if asnobody git clone --quiet --no-checkout "$RI_REPO" "$BUILD/src/RelayInformer" \
       && asnobody git -C "$BUILD/src/RelayInformer" -c advice.detachedHead=false checkout --quiet "$RI_COMMIT" \
       && [[ $(asnobody git -C "$BUILD/src/RelayInformer" rev-parse HEAD) == "$RI_COMMIT" ]] \
       && [[ $(asnobody git -C "$BUILD/src/RelayInformer" rev-parse 'HEAD^{tree}') == "$RI_TREE" ]] \
       && python3 -I - "$NW_DIR/references/tool-pins.yaml" "$BUILD/src/RelayInformer" <<'PY'
import hashlib, sys, yaml
pins = yaml.safe_load(open(sys.argv[1]))["relayinformer"]["files"]
bad = [f for f, h in pins.items() if hashlib.sha256(open(f"{sys.argv[2]}/{f}", "rb").read()).hexdigest() != h]
sys.exit(f"hash mismatch: {bad}" if bad else 0)
PY
    then
      ok "RelayInformer ${RI_COMMIT:0:7}: commit, tree and lock hashes verified"
      # the environment lives where it is used later (venv paths are absolute): build it there, as nobody
      install -d -o nobody -g nogroup -m 700 "$RI_BASE"
      asnobody cp -a "$BUILD/src/RelayInformer/." "$RI_BASE/"
      if (cd "$RI_BASE/Python" && asnobody "$UV" sync --locked --quiet --python /usr/bin/python3); then
        chown -R root:root "$RI_BASE" && chmod -R go-w "$RI_BASE" && chmod 755 "$RI_BASE"
        "$NW_DIR/scripts/patch-relayinformer.sh" "$RI_BASE/Python" || warn "patch for German SQL messages not applied"
        RI_DIR="$RI_BASE/Python"; EPA_ON=true
        ok "RelayInformer ready: $RI_DIR/.venv/bin/relayinformer (root-owned)"
      else
        err "uv sync failed – RelayInformer not installed"; rm -rf "$RI_BASE"
      fi
    else
      err "RelayInformer does not match the pinned version (commit/tree/lock) – not installed"
    fi
    rm -rf "$BUILD"
  fi
else
  warn "skipped – MSSQL EPA will then show \"Not checked\""
fi

# ── 4 Configuration ──────────────────────────────────────────────────────────
head_ "4/9 Configuration ($CONF)"
mkdir -p "$CONF_DIR"; chmod 750 "$CONF_DIR"
if [[ ! -f $CONF_DIR/mitigations.yaml ]]; then
  install -m 600 "$NW_DIR/config/mitigations.example.yaml" "$CONF_DIR/mitigations.yaml"
  ok "mitigation planning status created: $CONF_DIR/mitigations.yaml"
else
  ok "mitigation planning status present – unchanged"
fi
WRITE_CONF=true
if [[ -f $CONF ]]; then
  if yesno "The configuration already exists. Keep it?" y; then WRITE_CONF=false; ok "kept"; fi
fi
if $WRITE_CONF; then
  ask PROJ "Project name (shown as the title of the report)" "Internal network validation"

  DEF_DOM="$(dnsdomainname 2>/dev/null || true)"
  [[ -z $DEF_DOM ]] && DEF_DOM="$(awk '/^(search|domain)/{print $2; exit}' /etc/resolv.conf 2>/dev/null || true)"
  while :; do ask DOM "AD domain (FQDN, e.g. corp.local)" "$DEF_DOM"; [[ $DOM == *.* ]] && break; err "Please enter an FQDN"; done

  DEF_DC="$(python3 -I -c 'import socket,sys
try: print(socket.gethostbyname(sys.argv[1]))
except Exception: pass' "$DOM")"
  while :; do ask DCIP "IP of a domain controller" "$DEF_DC"; valid_ip "$DCIP" && break; err "Not a valid IP"; done

  say "Network interfaces:"; { ip -br addr 2>/dev/null || ls /sys/class/net; } | sed 's/^/   /'
  DEF_IF="$( { ip route get 1.1.1.1 2>/dev/null || true; } | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
  while :; do ask IFACE "Interface for the scan" "${DEF_IF:-eth0}"; [[ -e /sys/class/net/$IFACE ]] && break; err "Interface $IFACE does not exist"; done

  while :; do ask SCOPE "Scope: networks, comma-separated (e.g. 10.70.0.0/24,10.80.0.0/24)" ""; [[ -n $SCOPE ]] && valid_net "$SCOPE" && break; err "At least one valid network (e.g. 10.70.0.0/24)"; done
  while :; do ask EXCL "Exclusions, comma-separated (telephony, tills, OT …), empty = none" ""; [[ -z $EXCL ]] && break; valid_net "$EXCL" && break; err "Invalid input"; done

  WINDOWS=""
  if yesno "Allow scans only in fixed time windows? (manual runs then need --force)" n; then
    while :; do ask WIN "Time window from-to (HH:MM-HH:MM)" "00:30-05:30"; [[ $WIN =~ ^[0-2][0-9]:[0-5][0-9]-[0-2][0-9]:[0-5][0-9]$ ]] && break; err "Format HH:MM-HH:MM"; done
    WINDOWS="$WIN"
  fi
  ask EGRESS "Test target for outbound SMB (port 445), - = test off" "portquiz.net"

  [[ -f $CONF ]] && backup "$CONF"
  NW_PROJ="$PROJ" NW_DOM="$DOM" NW_DC="$DCIP" NW_IF="$IFACE" NW_SCOPE="$SCOPE" NW_EXCL="$EXCL" NW_WIN="$WINDOWS" \
  NW_EGRESS="$EGRESS" NW_RI="$RI_DIR" NW_EPA="$EPA_ON" NW_CREDS="$CREDS" NW_OUT="$OUT" \
  python3 -I - "$NW_DIR/config/scope.example.yaml" "$CONF.new" <<'PY'
import os, re, sys
src, dst = sys.argv[1], sys.argv[2]
E = os.environ
t = open(src, encoding="utf-8").read()
def line(key, val, text):
    def rep(m):
        rest = text[m.end():m.end() + 1]
        return f"{m.group(1)} {val}" + ("   " if rest == "#" else "")
    return re.sub(rf"^(\s*{re.escape(key)}:)[^\n#]*", rep, text, count=1, flags=re.M)
nets = [n.strip() for n in E["NW_SCOPE"].split(",") if n.strip()]
excl = [n.strip() for n in E["NW_EXCL"].split(",") if n.strip()]
t = re.sub(r"(  include:\n)(?:    - .*\n)+", lambda m: m.group(1) + "".join(f"    - {n}\n" for n in nets), t, count=1)
t = re.sub(r"^  exclude: .*$", "  exclude: [" + ", ".join(excl) + "]", t, count=1, flags=re.M)
t = line("project", '"' + E["NW_PROJ"].replace('"', "'") + '"', t)
t = line("domain", E["NW_DOM"], t)
t = line("dc_ip", E["NW_DC"], t)
t = line("credentials_file", E["NW_CREDS"], t)
t = line("interface", E["NW_IF"], t)
t = line("egress_test_host", "" if E["NW_EGRESS"] in ("-", "") else E["NW_EGRESS"], t)
t = line("output_dir", E["NW_OUT"], t)
win = E["NW_WIN"]
wins = f'\n    - ["{win.split("-")[0]}", "{win.split("-")[1]}"]' if win else " []"
t = re.sub(r"  windows:\n    - \[.*\]\n", f"  windows:{wins}\n", t, count=1)
t = re.sub(r"(mssql_epa:\n  enabled:)[^\n#]*", lambda m: m.group(1) + (" true" if E["NW_EPA"] == "true" else " false") + "  ", t, count=1)
if E["NW_RI"]:
    t = line("relayinformer_dir", E["NW_RI"], t)
try:
    import yaml
    c = yaml.safe_load(t)
    assert c["scope"]["include"] == nets and c["ad"]["dc_ip"] == E["NW_DC"]
except ImportError:
    pass
open(dst, "w", encoding="utf-8").write(t)
PY
  install -m 640 -o root -g root "$CONF.new" "$CONF" && rm -f "$CONF.new"
  ok "written: $CONF"
fi

# ── 5 Credentials ────────────────────────────────────────────────────────────
head_ "5/9 Audit-Account ($CREDS)"
say "A regular domain user without admin rights, used only for n8watch."
WRITE_CREDS=true
if [[ -f $CREDS ]]; then
  if yesno "The credentials already exist. Keep them?" y; then WRITE_CREDS=false; ok "kept"; fi
fi
if $WRITE_CREDS; then
  while :; do
    ask AUSER "User name (without domain)" "svc-n8watch"
    AUSER="${AUSER##*\\}"; AUSER="${AUSER%%@*}"
    [[ -n $AUSER && $AUSER != *" "* ]] && break; err "Invalid name"
  done
  while :; do
    read -r -s -p "Password: " P1 || true; echo
    read -r -s -p "Repeat password: " P2 || true; echo
    if [[ -z $P1 ]]; then err "empty"; continue; fi
    if [[ $P1 != "$P2" ]]; then err "does not match"; continue; fi
    if [[ $P1 =~ ^[\"\'] || $P1 =~ [\"\']$ ]]; then warn "the password starts/ends with a quote – it is stripped when read"; fi
    break
  done
  [[ -f $CREDS ]] && backup "$CREDS"
  ( umask 077; printf 'AUDIT_USER=%s\nAUDIT_PASS=%s\n' "$AUSER" "$P1" > "$CREDS.new" )
  chown root:root "$CREDS.new"; chmod 600 "$CREDS.new"; mv -f "$CREDS.new" "$CREDS"
  unset P1 P2
  ok "written: $CREDS (readable by root only)"
fi

# ── 6 Results folder ─────────────────────────────────────────────────────────
head_ "6/9 Results folder"
mkdir -p "$OUT"; chmod 750 "$OUT"
ok "$OUT"

# ── 7 Self-test ──────────────────────────────────────────────────────────────
head_ "7/9 Self-test (offline)"
STDIR=$(mktemp -d)                      # not a fixed name in /tmp: root writes the file
if python3 -I "$NW_DIR/tests/selftest.py" --html "$STDIR/selftest.html" | tail -1 | grep -q PASSED; then
  ok "self-test passed"
else
  err "self-test failed: python3 -I $NW_DIR/tests/selftest.py"
fi
rm -rf "$STDIR"

# ── 8 Check credentials + preflight ──────────────────────────────────────────
head_ "8/9 Checks"
if yesno "Check the credentials now with exactly one logon at the DC?" y; then
  "$NW_DIR/scripts/n8watch.py" --config "$CONF" check-creds || warn "please check user/password (sudo nano $CREDS)"
fi
say ""
"$NW_DIR/scripts/n8watch.py" --config "$CONF" preflight || true

# ── 9 Schedule ───────────────────────────────────────────────────────────────
head_ "9/9 Schedule"
if yesno "Set up recurring runs with systemd timers now?" n; then
  "$NW_DIR/scripts/n8watch.py" --config "$CONF" install-schedule
else
  ok "no schedule set up – runs only manually (later: n8watch.py install-schedule)"
fi

head_ "Done"
say "Next steps (single tests, see $NW_DIR/references/single-tests.md):"
say "  sudo $NW_DIR/scripts/n8watch.py run --only wpad --target <ip> --force"
say "  sudo $NW_DIR/scripts/n8watch.py run --only tcp  --target <ip> --force"
say "Before that: mark the scanner IP as an audit source in the SIEM/on the firewall."
