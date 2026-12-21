#!/usr/bin/env bash
# Move the console and its database to a service account without sudo and without a login shell (AP-06).
#   sudo deploy/migrate-service-account.sh --from <current web user> [--to n8web]
# 1. creates the system account (if missing) and checks it has no sudo rights
# 2. stops console and worker, copies the database folder to the new account's home (the old one stays as it is –
#    nothing is deleted), hands the copy over, points worker.yaml at it (backup first)
# 3. prints the two installer calls to run next (they rewrite units and web.yaml for the new account)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "[-] run with sudo"; exit 1; }
FROM="" TO=n8web
while (($#)); do case $1 in --from) FROM=$2; shift 2;; --to) TO=$2; shift 2;;
  -h|--help) sed -n '2,8p' "$0"; exit 0;; *) echo "[-] unknown option $1"; exit 2;; esac; done
[[ -n $FROM ]] && id "$FROM" >/dev/null || { echo "[-] --from <current web user> (owner of the database today)"; exit 2; }
[[ $TO =~ ^[a-z][a-z0-9_-]{1,30}$ && $TO != root && $TO != "$FROM" ]] || { echo "[-] --to: a new account name"; exit 2; }
STAMP=$(date +%Y%m%d-%H%M%S)

echo "── 1/4 Service account $TO"
if ! id "$TO" >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "/var/lib/$TO" --create-home --shell /usr/sbin/nologin "$TO"
  echo "[+] created: $(getent passwd "$TO")"
else
  echo "[*] exists: $(getent passwd "$TO")"
fi
chmod 700 "$(getent passwd "$TO" | cut -d: -f6)"
if id -nG "$TO" | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin|adm|root' || sudo -l -U "$TO" 2>/dev/null | grep -q '(ALL'; then
  echo "[-] $TO has administrator rights – remove them first (groups: $(id -nG "$TO"))"; exit 1
fi
echo "[+] no sudo rights, shell $(getent passwd "$TO" | cut -d: -f7)"

OLD="$(getent passwd "$FROM" | cut -d: -f6)/.local/share/n8watch-web"
NEW="$(getent passwd "$TO" | cut -d: -f6)/.local/share/n8watch-web"
[[ -f $OLD/n8web.db ]] || { echo "[-] no database in $OLD"; exit 1; }
[[ ! -e $NEW ]] || { echo "[-] $NEW exists already – check it, then remove or rename it by hand"; ls -la "$NEW"; exit 1; }

echo "── 2/4 Stop console and worker"
systemctl stop n8web-web n8web-worker 2>/dev/null || true
systemctl is-active --quiet n8web-web n8web-worker && { echo "[-] services still running"; exit 1; } || true

echo "── 3/4 Copy the database folder (the old one is kept)"
ls -la "$OLD"
install -d -m 700 "$(dirname "$NEW")"
cp -a "$OLD" "$NEW"
chown -R "$TO:$TO" "$(getent passwd "$TO" | cut -d: -f6)/.local"
find "$NEW" -type d -exec chmod 700 {} + ; find "$NEW" -type f -exec chmod 600 {} +
echo "[+] $NEW ($(du -sh "$NEW" | cut -f1)), owner $TO"
if [[ -f /etc/n8watch-web/worker.yaml ]]; then
  cp -a /etc/n8watch-web/worker.yaml "/etc/n8watch-web/worker.yaml.bak-$STAMP"
  sed -i "s|$OLD|$NEW|g" /etc/n8watch-web/worker.yaml
  echo "[+] worker.yaml points to $NEW (backup worker.yaml.bak-$STAMP)"
fi

echo "── 4/4 Next"
echo "    sudo deploy/install-worker.sh $TO"
echo "    sudo deploy/install-sso.sh --host <host> [--tenant … --client …] [--accounts] --user $TO"
echo "    sudo systemctl enable --now n8web-worker && systemctl status n8web-web n8web-worker --no-pager"
echo "    Local accounts from now on: sudo -u $TO python3 -I /opt/n8watch-web/n8web.py -c /etc/n8watch-web/web.yaml user list"
echo "    The old folder $OLD stays untouched – remove it yourself once everything works."
