#!/usr/bin/env bash
# Déclenche la collecte si et seulement si la préqualification sous verrou réussit.
set -euo pipefail
umask 077
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$PWD/runtime/deps" PYTHONDONTWRITEBYTECODE=1 TRG_LANE=p2 TMPDIR="$PWD/tmp"
test "$(basename "$PWD")" = trg-kind-20261228t1329z-3b4e2d1
test "$(basename "$(dirname "$PWD")")" = v2.3
test "$(sha256sum protocol.yaml|cut -d' ' -f1)" = 4dd0be4577c777a4eb1dd95a743eb2d54b43efa9a6f60afd3d2dba35f72a9d69
test -s continuation/inventory/cluster-id-p2.json
test ! -e continuation/inventory/cleanup-p2.json
test -f continuation/tmp/kind-p2.conf
test -f continuation/logs/attempts.jsonl
python3 -I -B - <<'PY'
import json,hashlib
from pathlib import Path
p=json.loads(Path('protocol.yaml').read_bytes())
for folder,pins in [(Path(),p['support']),(Path('continuation'),p['inputs'])]:
    for k,h in pins.items():
        path=folder/k
        if k in ('tools/trg','tools/p14-agent'):
            path=Path.home()/'trg-azure'/p['campaign']/'continuation'/k
        if path.resolve()!=path.absolute() or hashlib.sha256(path.read_bytes()).hexdigest()!=h:
            raise ValueError('Entrée instrumentale modifiée')
PY
TRG_CLOCK_RECEIPT=$(mktemp "$TMPDIR/controle-horloge-p2-XXXXXXXX")
export TRG_CLOCK_RECEIPT
echo "Contrôle privé $(basename "$TRG_CLOCK_RECEIPT")"
exec bash tools/resume.sh p2 collect
