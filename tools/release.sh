#!/usr/bin/env bash
# Release with mandatory security gates.
#   tools/release.sh [-o out.zip] [--forbid REGEX]                      stable: every gate must run and pass
#   tools/release.sh --dev [--skip gitleaks,pip-audit,sbom,security-tests] [-o out.zip]   development build
# Gates: clean tree · full lockfile with hashes · secret patterns · gitleaks · pip-audit (requirements.lock) · self-test ·
#        security test (root) · SBOM (CycloneDX). A stable release cannot be built if a gate is missing or fails;
#        skipping is only possible for --dev builds and is written into <out>.gates.txt and the file name.
# The hardened n8watch core is part of this repository (core/) and is tested and released with the console.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
NAME=$(basename "$PWD"); MODE=stable; SKIP=""; OUT=""; FORBID=${RELEASE_FORBID:-}
while (($#)); do case $1 in
  --dev) MODE=dev;; --skip) SKIP=$2; shift;; -o) OUT=$2; shift;; --forbid) FORBID=$2; shift;;
  *) echo "unknown option $1"; exit 2;; esac; shift; done
[[ $MODE == stable && -n $SKIP ]] && { echo "[-] --skip is only allowed with --dev"; exit 2; }
SHA=$(git rev-parse --short HEAD)
OUT=${OUT:-$(mktemp -d)/$NAME-$SHA.zip}      # own folder: nobody else can prepare the names in it
[[ $MODE == dev ]] && OUT=${OUT%.zip}-dev.zip
LOG="$OUT.gates.txt"; : > "$LOG"
N8W="$PWD/core"; [[ -f $N8W/scripts/n8watch.py ]] || { echo "[-] core/ missing"; exit 1; }
fail=0
skipped() { [[ ",$SKIP," == *",$1,"* ]]; }
gate() {  # gate NAME CMD…  – runs, records; a missing tool counts as failed (unless skipped in dev)
  local g=$1; shift
  if skipped "$g"; then echo "SKIPPED  $g (dev build)" | tee -a "$LOG"; return; fi
  "$@" >"$LOG.$g.out" 2>&1; local rc=$?
  if ((rc == 0)); then echo "PASSED   $g" | tee -a "$LOG"
  elif ((rc == 2)); then echo "NOT RUN  $g  (precondition missing – blocks the release; see $LOG.$g.out)" | tee -a "$LOG"
    tail -5 "$LOG.$g.out"; fail=1
  else echo "FAILED   $g  (exit $rc, see $LOG.$g.out)" | tee -a "$LOG"; tail -5 "$LOG.$g.out"; fail=1; fi
}
need() { command -v "$1" >/dev/null || { echo "$1 not installed"; return 1; }; }

echo "$NAME $SHA – $MODE build $(date -Iseconds)" | tee -a "$LOG"
gate clean        bash -c '[[ -z $(git status --porcelain) ]] || { git status --short; exit 1; }'
gate lockfile     bash -c 'test -s requirements.lock && grep -q -- "--hash=sha256:" requirements.lock && ! grep -vE "^\s*(#|$|--hash|\\\\)" requirements.lock | grep -vE "==[^ ]+ *\\\\?$"' 
gate secrets      bash -c 'git grep -nIE -- "-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[bap]-[A-Za-z0-9-]{10,}" -- ":!tools/release.sh"; [[ $? -eq 1 ]]'
[[ -n $FORBID ]] && gate names bash -c "git grep -nIiE -- \"\$1\" -- ':!tools/release.sh'; [[ \$? -eq 1 ]]" _ "$FORBID"
gate gitleaks     bash -c 'command -v gitleaks >/dev/null || { echo "gitleaks not installed"; exit 1; }; gitleaks detect --no-banner --redact -s .'
gate pip-audit    bash -c 'command -v pip-audit >/dev/null || { echo "pip-audit not installed"; exit 1; }; pip-audit --progress-spinner off -r requirements.lock'
gate core-pip-audit bash -c 'command -v pip-audit >/dev/null || { echo "pip-audit not installed"; exit 1; }; pip-audit --progress-spinner off -r core/requirements.lock'
gate core-tests          python3 core/tests/selftest.py --html "$LOG.selftest.out"
gate core-security-tests bash -c '[[ $EUID -eq 0 ]] || { echo "needs root (sudo)"; exit 1; }; python3 core/tests/security_test.py'
gate tests               python3 tests/selftest.py --n8watch "$N8W"
gate security-tests      bash -c '[[ $EUID -eq 0 ]] || { echo "needs root (sudo)"; exit 1; }; python3 -I tests/security_test.py --n8watch "$1"' _ "$N8W"
if [[ $MODE == stable ]] || ! skipped sbom; then
  # SBOM of the whole delivery: console (requirements.lock) and scanner core (core/requirements.lock), one version per
  # package (tools/merge-locks.py refuses conflicts); every locked package must be a component
  gate sbom bash -c 'command -v cyclonedx-py >/dev/null || { echo "cyclonedx-py not installed (pip install cyclonedx-bom)"; exit 1; }; t=$(mktemp); python3 -I tools/merge-locks.py requirements.lock core/requirements.lock > "$t" || exit 1; cyclonedx-py requirements "$t" -o "$1" || exit 1; python3 -I -c "import json,re,sys; d=json.load(open(sys.argv[1])); have={(c[\"name\"].lower().replace(\"_\",\"-\"), c[\"version\"]) for c in d.get(\"components\",[])}; want={(m.group(1).lower().replace(\"_\",\"-\"), m.group(2)) for m in re.finditer(r\"^([A-Za-z0-9_.-]+)==([^ \\\\\\n]+)\", open(sys.argv[2]).read(), re.M)}; miss=sorted(want-have); print(len(have), \"components,\", len(want), \"locked (console + core)\"); print(\"missing:\", miss) if miss else None; sys.exit(1 if miss else 0)" "$1" "$t"; rc=$?; rm -f "$t"; exit $rc' _ "$OUT.sbom.json"
fi
if ((fail)); then echo "[-] release blocked – see $LOG and $LOG.<gate>.out" | tee -a "$LOG"; exit 1; fi
rm -f "$LOG".*.out 2>/dev/null || true
# BUILD exists only in the archive: a commit cannot contain its own id. The console shows it in the footer.
BUILD=$SHA; [[ $MODE == dev ]] && BUILD=$SHA-dev
git archive --format=zip --prefix="$NAME/" --add-virtual-file="$NAME/BUILD:$BUILD" -o "$OUT" HEAD && python3 -I -m zipfile -t "$OUT" >/dev/null \
  && python3 -I -c 'import sys, zipfile; sys.exit(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]).decode() != sys.argv[3])' "$OUT" "$NAME/BUILD" "$BUILD" \
  || { rm -f "$OUT"; echo "[-] the archive could not be written – no release" | tee -a "$LOG"; exit 1; }
# bind the evidence to the archive: commit, tree and archive hash in the gate log; one SHA256SUMS for all files
{ echo "commit   $(git rev-parse HEAD)"; echo "tree     $(git rev-parse HEAD^{tree})"
  echo "archive  sha256:$(sha256sum "$OUT" | cut -d' ' -f1)  $(basename "$OUT")"
  [[ -f $OUT.sbom.json ]] && echo "sbom     sha256:$(sha256sum "$OUT.sbom.json" | cut -d' ' -f1)"; } | tee -a "$LOG"
echo "[+] $OUT ($MODE, $SHA)" | tee -a "$LOG"
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" "$(basename "$LOG")" $( [[ -f $OUT.sbom.json ]] && basename "$OUT.sbom.json") > "$(basename "$OUT").SHA256SUMS")
if [[ -n ${RELEASE_SIGN_KEY:-} ]]; then      # optional: detached signature over the checksums (gpg key id)
  gpg --batch --yes --local-user "$RELEASE_SIGN_KEY" --detach-sign --armor "$OUT.SHA256SUMS" && echo "[+] signed $OUT.SHA256SUMS.asc"
elif [[ $MODE == stable ]]; then
  echo "[!] not signed – set RELEASE_SIGN_KEY=<gpg key id> to sign the checksums"
fi
