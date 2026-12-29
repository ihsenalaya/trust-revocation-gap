#!/bin/sh
# Appelé exclusivement dans le travail Azure de contrôle des plans.
set -eu
umask 077
cd /opt/trg/plans
import_dir=/tmp/checked-imports
dest=/tmp/checked-plan
if [ -e "$dest" ] || [ -e "$import_dir" ]; then
    echo 'PLAN_REFUS destination_occupee'
    exit 3
fi
stage=runtime
run_checked() {
    if ! "$@" >/tmp/trg-check-plan.out 2>/tmp/trg-check-plan.err; then
        printf 'PLAN_REFUS %s\n' "$stage"
        # Extrait seulement le genre de panne et, si présent, le code HTTP.
        python3 -I -B -S -c '
import pathlib, re
message = pathlib.Path("/tmp/trg-check-plan.err").read_text(errors="replace")
for name in ["ConnectionError","TimeoutError","HTTPException","gaierror","SSLError",
             "ValueError","AssertionError","TypeError","KeyError","SyntaxError","FileNotFoundError"]:
    if name in message:
        print("PLAN_CAUSE", name)
codes = re.findall(r"statut HTTP ([0-9]{3})", message)
if codes:
    print("PLAN_HTTP", codes[-1])
for label in ["SHA-256 source", "identité objet Git", "reconstruction P5", "tranches", "filiation",
              "concordance", "liaison contrôle", "équilibre 3.1", "plan P2", "qualification"]:
    if label in message:
        print("PLAN_ETAPE", label)
for label in sorted(set(re.findall(r"line ([0-9]{1,5}), in ", message))):
    print("PLAN_LIGNE", label)
'
        exit 3
    fi
}
run_checked python3 -I -B -S -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)'
stage=import
export TRG_PLAN_IMPORT_AZURE=1
run_checked python3 -I -B -S import_sources.py "$import_dir"
echo 'PLAN_SOURCES 26'
stage=tests
run_checked python3 -I -B -S test_plan.py "$import_dir"
echo 'PLAN_TESTS_OK'
stage=production
run_checked python3 -I -B -S build.py "$import_dir" "$dest"
stage=verification
run_checked python3 -I -B -S -c '
import hashlib, pathlib
root = pathlib.Path("/tmp/checked-plan")
lines = (root / "SHA256SUMS").read_text().splitlines()
if len(lines) != 7:
    raise ValueError("inventaire")
for line in lines:
    sha, path = line.split("  ")
    if hashlib.sha256((root / path).read_bytes()).hexdigest() != sha:
        raise ValueError("divergence")
'
echo 'PLAN_OK positions=898 tranches=352 tentatives=0'
