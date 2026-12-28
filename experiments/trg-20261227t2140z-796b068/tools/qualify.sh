#!/bin/bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$PWD/tmp/deps"
export TMPDIR="$PWD/tmp"
test "$(python3 -c 'import cryptography,platform;print(platform.python_version(),cryptography.__version__)')" = "3.12.16 48.0.1"
for stage in ramp calibration; do
  timeout --signal=TERM --kill-after=135s 2000 python3 -m src.runner "$stage"
done
