#!/bin/bash
# Called inside an Ubuntu 22.04 shell with this campaign as its working directory.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$PWD/tmp/deps"
export TMPDIR="$PWD/tmp"
test "$(basename "$PWD")" = trg-20261227t2140z-796b068
test -e inventory/protocol.sha256
python3 -m src.runner dry
python3 -c 'from src.lab import verify_inputs;verify_inputs()'
tmux -L trg796b068 new-session -d -s trgmain -c "$PWD" 'bash tools/main.sh'
echo 'tmux trgmain launched'
