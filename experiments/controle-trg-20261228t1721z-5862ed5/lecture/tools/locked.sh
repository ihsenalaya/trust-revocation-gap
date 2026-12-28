#!/bin/bash
set -euo pipefail
umask 077
: "${TRG_FILTER:?chemin du filtre requis}"
: "${TRG_LANE:?kindnet ou p2 requis}"
: "${TRG_OUT:?destination neuve requise}"
case "$TRG_LANE" in kindnet|p2) ;; *) exit 64 ;; esac
export TRG_LANE
test -f "$TRG_FILTER"
test "${TRG_FILTER:0:1}" = "/"
mkdir -m 700 "$TRG_OUT"
export PYTHONPATH="$PWD/runtime/deps" PYTHONDONTWRITEBYTECODE=1
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
digest(){
  if test -f continuation/logs/attempts.jsonl; then sha256sum continuation/logs/attempts.jsonl | cut -d' ' -f1
  else printf '%s\n' absent; fi
}
before=$(digest)
bash tools/resume.sh "$TRG_LANE" review > "$TRG_OUT/review.log"
exec 8>>continuation/tmp/session.lock
flock -n 8
exec 9>>continuation/tmp/lock
flock -n 9
test "$before" = "$(digest)"
rapport=$(mktemp "$PWD/tmp/etat-${TRG_LANE}-XXXXXXXX")
rc=0
python3 -B tools/complete.py >"$rapport" || rc=$?
printf 'Rapport %s, code global %s\n' "$(basename "$rapport")" "$rc"
case "$rc" in 0|2) ;; *) exit "$rc" ;; esac
cp --no-clobber "$rapport" "$TRG_OUT/complete.json"
for lane in "$TRG_LANE" all; do
  result=0
  python3 -B "$TRG_FILTER" "$lane" --protocol protocol.yaml --report "$rapport" >"$TRG_OUT/$lane.json" || result=$?
  printf '%s %s\n' "$lane" "$result" >> "$TRG_OUT/exit-codes"
  case "$result" in 0|2) ;; *) exit "$result" ;; esac
  if test "$lane" = "$TRG_LANE"; then chosen="$result"; fi
done
test "$before" = "$(digest)"
printf '%s\n' "$before" >"$TRG_OUT/journal.sha256"
printf '%s %s\n' complete "$rc" >> "$TRG_OUT/exit-codes"
sha256sum protocol.yaml tools/complete.py "$rapport" "$TRG_FILTER" |awk -F'  ' '{n=split($2,a,"/");print $1"  "a[n]}' >"$TRG_OUT/pins.txt"
date -u +%FT%TZ > "$TRG_OUT/utc"
cat "$TRG_OUT/review.log" "$TRG_OUT/exit-codes"
exit "$chosen"
