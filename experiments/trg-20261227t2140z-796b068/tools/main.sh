#!/bin/bash
# Execute from this campaign root under Ubuntu-22.04. A bounded run with an explicit exit receipt.
set -eu
umask 077
export PYTHONDONTWRITEBYTECODE=1
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$PWD/tmp/deps"
export TMPDIR="$PWD/tmp"
test "$(python3 -c 'import cryptography,platform;print(platform.python_version(),cryptography.__version__)')" = "3.12.16 48.0.1"
test "$(/usr/local/bin/kubectl version --client -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["clientVersion"]["gitVersion"])')" = v1.36.1
job="$(date -u +%Y%m%dT%H%M%SZ)-$$"
log="$PWD/logs/run-$job.log"
receipt="$PWD/logs/run-$job.exit"
test ! -e "$log"
printf '%s\n' "$job" > "$PWD/tmp/active"
trap 'code=$?; printf "%s\n" "$code" > "$receipt"' EXIT
if [ "$#" = 0 ]; then
    pending="$(python3 -B - <<'PY'
import json
from pathlib import Path
events=[json.loads(line) for line in Path('logs/attempts.jsonl').read_text().splitlines()]
done={r['trial'] for r in events if r.get('stage')=='main' and r['tag']=='end' and r['status'] in ['ok','failed','censored']}
print('\n'.join(t['id'] for t in json.loads(Path('protocol.yaml').read_text())['main'] if t['id'] not in done))
PY
)"
    if [ -z "$pending" ]; then echo 'all scheduled units have receipts' > "$log"; exit 0; fi
    mapfile -t remaining <<< "$pending"
    set -- "${remaining[@]}"
fi
timeout --foreground --signal=TERM --kill-after=150s 12h python3 -B -u -m src.runner main "$@" > "$log" 2>&1
