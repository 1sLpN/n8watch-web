#!/usr/bin/env bash
# Install the n8watch-web worker for root: code to /opt/n8watch-web (root-owned), config /etc/n8watch-web/worker.yaml,
# systemd unit. The web app itself keeps running from your copy as your user (./n8web.py serve).
#   sudo deploy/install-worker.sh <web-user>        e.g. sudo deploy/install-worker.sh n8web
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "[-] run with sudo"; exit 1; }
WUSER=${1:-${SUDO_USER:-}}
[[ -n $WUSER && $WUSER != root ]] || { echo "[-] name the user who runs the web app: sudo $0 <user>"; exit 1; }
id "$WUSER" >/dev/null || exit 1
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST=/opt/n8watch-web
UHOME=$(getent passwd "$WUSER" | cut -d: -f6)
DBDIR="$UHOME/.local/share/n8watch-web"
N8W=/opt/n8watch
[[ -f $N8W/scripts/n8watch.py ]] || { echo "[-] $N8W missing – run sudo ./setup.sh or deploy/install-core-worker.sh (installs the core from core/ first)"; exit 1; }
STAMP=$(date +%Y%m%d-%H%M%S)

if [[ -d $DST ]]; then cp -a "$DST" "$DST.bak-$STAMP"; echo "[+] backup: $DST.bak-$STAMP"; fi
install -d -o root -g root -m 755 "$DST"
tar -C "$SRC" --exclude=./core --exclude=.git --exclude=__pycache__ --exclude='*.pyc' --exclude=config/web.yaml -cf - . \
  | tar -C "$DST" --no-same-owner -xf -
# build id for the footer: readable for the console whatever the umask when unpacking; none after an install from a git clone
if [[ -f $SRC/BUILD ]]; then chmod 644 "$DST/BUILD"; else rm -f "$DST/BUILD"; fi
chown -R root:root "$DST" && chmod -R go-w "$DST"
echo "[+] code: $DST (root-owned)"

install -d -o root -g root -m 755 /etc/n8watch-web
if [[ ! -f /etc/n8watch-web/worker.yaml ]]; then
  umask 077
  cat > /etc/n8watch-web/worker.yaml <<Y
# n8watch-web worker (root) – root-owned, otherwise the worker refuses to start
n8watch_dir: $N8W
db: $DBDIR/n8web.db
audit_log: $DBDIR/audit.jsonl
# n8watch_config: /etc/n8watch/scope.yaml
Y
  echo "[+] config: /etc/n8watch-web/worker.yaml"
else
  echo "[*] /etc/n8watch-web/worker.yaml exists – kept"
fi
chown root:root /etc/n8watch-web/worker.yaml && chmod 600 /etc/n8watch-web/worker.yaml

# with the rights of the web user: a link in their home never makes root create or hand over a folder elsewhere
[[ ! -L $DBDIR ]] || { echo "[-] $DBDIR is a symlink – refusing"; exit 1; }
runuser -u "$WUSER" -- install -d -m 700 "$DBDIR"
[[ $(stat -c %U "$DBDIR") == "$WUSER" ]] || { echo "[-] $DBDIR does not belong to $WUSER"; exit 1; }
sed "s|@DBDIR@|$DBDIR|" "$SRC/deploy/n8web-worker.service" > /etc/systemd/system/n8web-worker.service
chmod 644 /etc/systemd/system/n8web-worker.service
systemctl daemon-reload
echo "[+] unit installed – start with: sudo systemctl enable --now n8web-worker ; logs: journalctl -u n8web-worker -f"
echo "    Updates later: git pull in $SRC, then run this script again."
