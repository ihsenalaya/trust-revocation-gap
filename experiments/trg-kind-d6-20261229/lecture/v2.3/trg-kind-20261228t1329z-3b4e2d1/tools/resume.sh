#!/bin/bash
set -euo pipefail
umask 077
R=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
test "$(basename "$R")" = trg-kind-20261228t1329z-3b4e2d1
cd "$R/continuation"
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$R/runtime/deps" PYTHONDONTWRITEBYTECODE=1 TMPDIR="$R/tmp" TRG_LANE="$1"
case "$1" in
 kindnet) f=inventory/cluster-id.json; other=tmp/kind-p2.conf;;
 p2) f=inventory/cluster-id-p2.json; other=tmp/kind.conf;;
 *) exit 64;;
esac
test "$#" -eq 2
parent="$HOME/trg-azure/$(basename "$R")"
test "$parent" != "$R" && test -d "$parent/continuation/tmp"
exec 7<"$parent/continuation/tmp/session.lock"
flock -n 7
exec 6<"$parent/continuation/tmp/lock"
flock -n 6
test "$1" = p2
base="$HOME/trg-azure/reprise-20261228t1721z-5862ed5"
prior="$base/v2.1/$(basename "$R")"
test "$prior" != "$R" && test -d "$prior/continuation/tmp"
exec 5<"$prior/continuation/tmp/session.lock"
flock -n 5
exec 4<"$prior/continuation/tmp/lock"
flock -n 4
exec 10<"$base/v2.2/$(basename "$R")/continuation/tmp/session.lock"; flock -n 10
exec 11<"$base/v2.2/$(basename "$R")/continuation/tmp/lock"; flock -n 11
exec 8>>tmp/session.lock
flock -n 8
run(){ python3 -B -m src.runner "$@"; }
python3 -B -c 'from src import lab; lab.verify_inputs()'
case "$2" in
 check) python3 -B -m tools.create --check-owned;;
 recover) run recover;;
 review) run verify;;
 collect)
    test ! -e "$other"
    test ! -e "$parent/continuation/logs/attempts.jsonl"
    test ! -e "$parent/continuation/tmp/kind.conf"
    test ! -e "$parent/continuation/tmp/kind-p2.conf"
    test ! -e "$parent/continuation/inventory/cluster-id.json"
    test ! -e "$parent/continuation/inventory/cluster-id-p2.json"
    test -s "$f"; test ! -e inventory/cleanup-p2.json; test -f tmp/kind-p2.conf
    if test "$1" = p2; then python3 -B "$R/tools/preclose.py" before-p2; fi
    test ! -e tmp/PAUSE
    python3 -B -m tools.create --check-owned
    python3 -B -m tools.admission23
    python3 -B -m tools.create --check-owned
    started=$(date -u +%s)
    receipt="logs/session-$TRG_LANE-$started.jsonl"
    test ! -e "$receipt"
    printf '{"lane":"%s","start":%s}\n' "$TRG_LANE" "$started" >> "$receipt"
    trap 'rc=$?; printf "{\"exit\":%s,\"end\":%s}\n" "$rc" "$(date -u +%s)" >> "$receipt"; sync -f "$receipt"' EXIT
    run dry
    nextstage(){
       local remain=$((43200 - $(date -u +%s) + started))
       test "$remain" -gt 480 || exit 75
       TRG_SLICE_SECONDS="$remain" python3 -B -m src.runner "$@"
    }
    nextstage pilot
    if test "$1" = kindnet; then nextstage ramp; nextstage calibration; fi
    nextstage main
    if test "$1" = kindnet; then nextstage supplementary; fi
    run verify;;
 close)
    run verify
    python3 -B "$R/tools/preclose.py" "$1"
    if test ! -e "$R/backup-$1"; then python3 -B "$R/tools/backup.py"; fi
    (cd "$R/backup-$1" && sha256sum --quiet -c SHA256SUMS)
    python3 -B tools/teardown.py --delete-owned;;
 *) exit 64;;
esac
