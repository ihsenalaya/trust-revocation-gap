#!/usr/bin/env bash
# Optional extra test without modifying the four staged modules.
set -euo pipefail
export CGO_ENABLED=1 GOPROXY=off GOSUMDB=off GOWORK=off GOTOOLCHAIN=local
base="$(cd "$1" && pwd -P)"
here="$(cd "$(dirname "$0")" && pwd -P)"
for side in A B; do
  (
    cd "$base/$side-agent/agent32"
    tmp=$(mktemp -d)
    trap 'rm -f -- "$tmp/extra_test.go" "$tmp/overlay.json"; rmdir "$tmp"' EXIT
    python3 -I -B - "$here" "$side" "$tmp" <<'PY'
from pathlib import Path
import sys,json
here,side,tmp=Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3])
s=(here/'split_test.go').read_text()
if side=='B':
    for k in ('trg31-decision','trg31-anchor'):
        s=s.replace(k,k+'-b')
new=tmp/'extra_test.go'
new.write_text(s)
(tmp/'overlay.json').write_text(json.dumps({'Replace':{str(Path.cwd()/'extra_test.go'):str(new)}}))
PY
    go test -buildvcs=false -mod=readonly -race -count=4 -overlay "$tmp/overlay.json" -run '^Test(Renewal|Pending)' .
  )
done
