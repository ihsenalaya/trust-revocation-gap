#!/bin/bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$PWD/tmp/deps"
export TMPDIR="$PWD/tmp"
for i in {1..780}; do
    if [[ $(grep -c '^clean ' logs/calibration.log) == 4 ]]; then break; fi
    if grep -q 'invalid$' logs/calibration.log; then exit 1; fi
    sleep 1
done
test "$(grep -c '^clean ' logs/calibration.log)" = 4
sleep 1
timeout --foreground --signal=TERM --kill-after=135s 1200 python3 -m src.runner ramp
