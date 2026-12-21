#!/usr/bin/env bash
# n8watch-web: scanner core + worker in one go (building block – the guided way is ./setup.sh in the main folder):
#   1. the hardened n8watch core from core/  -> /opt/n8watch, configuration /etc/n8watch, results /var/lib/n8watch
#   2. the web console worker                -> /opt/n8watch-web, /etc/n8watch-web/worker.yaml, systemd unit
#   sudo deploy/install-core-worker.sh [<web-user>]
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "[-] run with sudo"; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"     # release folder (this script lives in deploy/)
WUSER=${1:-${SUDO_USER:-}}
echo "══ Part 1/2: n8watch core (hardened) ══"
bash "$HERE/core/install.sh"
[[ -f /opt/n8watch/scripts/n8watch.py ]] || { echo "[-] /opt/n8watch missing – answer 'Y' at '2/9 Protected install location'"; exit 1; }
# the worker needs <output_dir>/runs at its first start, before any scan has created it (same rights as n8watch uses)
OUT=$(python3 -I -c 'import yaml; print((yaml.safe_load(open("/etc/n8watch/scope.yaml")) or {}).get("output_dir") or "/var/lib/n8watch")' 2>/dev/null || echo /var/lib/n8watch)
install -d -o root -g root -m 700 "$OUT/runs" "$OUT/reports"
echo
echo "══ Part 2/2: web console worker ══"
bash "$HERE/deploy/install-worker.sh" "$WUSER"
