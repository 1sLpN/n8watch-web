#!/usr/bin/env bash
# Teaches RelayInformer the German SQL Server error messages.
# Without the patch RelayInformer treats "Fehler bei der Anmeldung für den Benutzer …" (= 18456) as "other"
# and aborts with "Prereq check failed" although the logon was valid.
# Usage: patch-relayinformer.sh <RelayInformer/Python folder>   (can be run repeatedly, creates a .bak)
set -euo pipefail
DIR="${1:-/opt/RelayInformer/Python}"
F="$DIR/relayinformer/informers/MssqlInformer.py"
[[ -f $F ]] || { echo "[-] not found: $F"; exit 1; }
if grep -q "Fehler bei der Anmeldung für den Benutzer" "$F"; then
  echo "[+] already patched: $F"; exit 0
fi
cp -p "$F" "$F.bak"
sed -i \
  -e 's/if "The login is from an untrusted domain" in error_messages:/if "The login is from an untrusted domain" in error_messages or "vertrauensw" in error_messages:/' \
  -e 's/elif "Login failed for" in error_messages:/elif "Login failed for" in error_messages or "Fehler bei der Anmeldung für den Benutzer" in error_messages:/' \
  "$F"
if grep -q "Fehler bei der Anmeldung für den Benutzer" "$F" && grep -q "vertrauensw" "$F"; then
  echo "[+] patched: $F (backup: $F.bak)"
else
  cp -p "$F.bak" "$F"; echo "[-] pattern not found – different RelayInformer version, nothing changed"; exit 1
fi
