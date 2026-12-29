#!/bin/bash
set -euo pipefail
umask 077
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
H=$(cd -- "$(dirname -- "$0")" && pwd -P)
Q=$(cd "$H/../../private/acquisition/trg-kind-20261228t1329z-3b4e2d1" && pwd -P)
test "$1" = collect
test "$(sha256sum "$Q/tools/session25.sh"|cut -d' ' -f1)" = 5d43c11b281a6076080d7fbe628bfc83b6b9c970c265a5d3d0f18f07b4210040
C=trg-kind-20261228t1329z-3b4e2d1
test "$(basename "$Q")" = "$C"
parent="$HOME/trg-azure/$C"
base="$HOME/trg-azure/reprise-20261228t1721z-5862ed5"
prior="$base/v2.1/$C"
old="$HOME/trg-azure/docker-20261229t1145z-3989f96/v2.3/$C"
past="$HOME/trg-azure/reprise-p2-20261229t1311z-2f23927/prive/backup-partial"
phase=$(basename "$(dirname "$Q")")
case "$phase" in instrument|acquisition) ;; *) exit 64;; esac
cd "$Q/continuation"
export PYTHONPATH="$Q/runtime/deps" PYTHONDONTWRITEBYTECODE=1 TMPDIR="$Q/tmp" TRG_LANE=p2
exec 7<"$parent/continuation/tmp/session.lock";flock -n 7
exec 6<"$parent/continuation/tmp/lock";flock -n 6
exec 5<"$prior/continuation/tmp/session.lock";flock -n 5
exec 4<"$prior/continuation/tmp/lock";flock -n 4
exec 10<"$base/v2.2/$C/continuation/tmp/session.lock";flock -n 10
exec 11<"$base/v2.2/$C/continuation/tmp/lock";flock -n 11
exec 12<"$old/continuation/tmp/session.lock";flock -n 12
exec 9<"$old/continuation/tmp/lock";flock -n 9
hist="$HOME/trg-azure/phase24-20261229t1448z-4690c29/private"
exec 15<"$hist/instrument/$C/continuation/tmp/session.lock";flock -n 15
exec 16<"$hist/instrument/$C/continuation/tmp/lock";flock -n 16
exec 17<"$hist/acquisition/$C/continuation/tmp/session.lock";flock -n 17
exec 18<"$hist/acquisition/$C/continuation/tmp/lock";flock -n 18
if test "$phase" = acquisition;then
 exec 19<"$Q/../../instrument/$C/continuation/tmp/session.lock";flock -n 19
 exec 20<"$Q/../../instrument/$C/continuation/tmp/lock";flock -n 20
fi
exec 8<tmp/session.lock;flock -n 8
run(){ python3 -B -m src.runner "$@"; }
python3 -B -c 'from src import lab; lab.verify_inputs()'
case "$1" in
verify) run verify; exit;;
collect) ;;
*) exit 64;;
esac
test ! -e tmp/kind.conf
test ! -e "$parent/continuation/logs/attempts.jsonl"
test ! -e "$parent/continuation/tmp/kind.conf"
test ! -e "$parent/continuation/tmp/kind-p2.conf"
test ! -e "$parent/continuation/inventory/cluster-id.json"
test ! -e "$parent/continuation/inventory/cluster-id-p2.json"
test -s inventory/cluster-id-p2.json;test ! -e inventory/cleanup-p2.json;test -s tmp/kind-p2.conf;test ! -e tmp/PAUSE
test "$(sha256sum "$past/SHA256SUMS"|cut -d' ' -f1)" = 685666510368e3b1ea51f546199d1ee16d57753835847916c2e8892cd6af99e1
(cd "$past"; sha256sum --quiet -c SHA256SUMS)
cmp "$past/logs/attempts.jsonl" "$old/continuation/logs/attempts.jsonl"
for pp in "instrument/points/45c93e391df1388ebe9606986d1d3484d11f109fa6a5048794d6c9aba823e635" "acquisition/points/be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226";do
 (cd "$hist/$pp";sha256sum --quiet -c SHA256SUMS; cmp logs/attempts.jsonl "$hist/${pp%%/*}/$C/continuation/logs/attempts.jsonl")
done
start=$(date -u +%s)
receipt=logs/session-p2-$start.jsonl
test ! -e "$receipt"
printf '{"phase":"%s","start":%s}\n' "$phase" "$start" >>"$receipt"
trap 'rc=$?; printf "{\"exit\":%s,\"end\":%s}\n" "$rc" "$(date -u +%s)" >> "$receipt"; sync -f "$receipt"' EXIT
echo "$phase before-p2 $(date -u +%FT%TZ)"
(cd "$old"; python3 -B tools/preclose.py before-p2)
python3 -B -m tools.create --check-owned
export TRG_SESSION_BYTES=$(stat -c %s logs/attempts.jsonl)
export TRG_CLOCK_RECEIPT="$Q/tmp/clock-$start.json"
(set -C; : >"$TRG_CLOCK_RECEIPT")
echo "$phase admission $(date -u +%FT%TZ)"
python3 -B -m tools.admission24
python3 -B -m tools.create --check-owned
run dry
if test "$phase" = instrument;then
 run pilot p2-plan-01
else
 run pilot
 python3 -B "$H/resume27.py" "$start"
 python3 -B -m tools.tranches24 "$start"
fi
run verify

