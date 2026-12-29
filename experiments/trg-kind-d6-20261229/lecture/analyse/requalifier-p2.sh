#!/usr/bin/env bash
# À utiliser depuis la racine PRIVÉE 2.2, uniquement sur la cible déjà provisionnée.
set -euo pipefail
umask 077
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$PWD/runtime/deps" PYTHONDONTWRITEBYTECODE=1 TRG_LANE=p2 TMPDIR="$PWD/tmp"
test "$(basename "$PWD")" = trg-kind-20261228t1329z-3b4e2d1
test "$(basename "$(dirname "$PWD")")" = v2.2
test "$(sha256sum protocol.yaml|cut -d' ' -f1)" = dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b
test -s continuation/inventory/cluster-id-p2.json
test ! -e continuation/inventory/cleanup-p2.json
test -f continuation/tmp/kind-p2.conf
test -f continuation/logs/attempts.jsonl
proof=$(mktemp "$TMPDIR/controle-horloge-p2-XXXXXXXX")
echo "Contrôle privé $(basename "$proof")"
(
  cd continuation
  exec 8>>tmp/session.lock
  flock -n 8
  python3 -B -m tools.create --check-owned
  python3 -B - "$proof" <<'PY'
import os,json,time,sys,hashlib
from pathlib import Path
src=Path('/sys/devices/system/clocksource/clocksource0/current_clocksource')
clock=src.read_text().strip()
def journal():return hashlib.sha256(Path('logs/attempts.jsonl').read_bytes()).hexdigest()
prior=journal()
t=time.monotonic_ns()
seq=[]
for step in range(481):
    time.sleep(max(0,(t+250000000*step-time.monotonic_ns())/1e9))
    a=time.monotonic_ns();u=time.time_ns();b=time.monotonic_ns()
    seq.append((u,u-b,u-a))
span=max(x[2] for x in seq)-min(x[1] for x in seq)
ok=span<=5000000 and clock==src.read_text().strip() and prior==journal()
with open(sys.argv[1],'w')as f:
    json.dump(dict(clock=clock,span_ns=span,accepted=ok,journal=prior,readings=seq),f)
    f.flush();os.fsync(f.fileno())
print('Amplitude UTC moins monotone en ms',span/1e6)
if not ok:sys.exit(75)
PY
  python3 -B -m tools.create --check-owned
)
bash tools/resume.sh p2 collect
