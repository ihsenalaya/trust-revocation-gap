#!/usr/bin/env bash
# Execute from a fresh throwaway projected context, never the source checkout.
set -euo pipefail
umask 077
[[ $# == 2 && $2 == /* && ! -e $2 && ! -L $2 ]] || exit 64
out=$2
export CGO_ENABLED=0 GOWORK=off GOENV=off GOTOOLCHAIN=local GOFLAGS= GOOS=linux GOARCH=amd64 GOAMD64=v1
export GOPROXY="${GOPROXY:-off}" GOSUMDB="${GOSUMDB:-off}"
[[ $(go env GOVERSION) == go1.27.5 && $(go env GOHOSTOS)/$(go env GOHOSTARCH) == linux/amd64 ]]
sha256sum --strict --quiet -c SHA256SUMS
lab="$PWD/src/trg-3-2-aks"
case "$1" in
control)
  # Only the read-only module fetch policy and the reviewed placement patch differ.
  python3 -I -B - "$lab/controller" <<'PY'
from pathlib import Path
import sys
src=Path(sys.argv[1])/"build.sh"
text=src.read_text()
stage='python3 -I -B "$here/overlay.py" stage'
for before,after in [(stage,stage+'\npython3 -I -B "$here/../pilot/overlay.py" guard'),
                     ("GOPROXY=off","GOPROXY"),("GOSUMDB=off","GOSUMDB")]:
    if text.count(before)!=1:
        raise ValueError("unexpected upstream build step")
    text=text.replace(before,after)
with src.with_name("build-pilot.sh").open("x") as f:
    f.write(text)
PY
  bash "$lab/controller/build-pilot.sh" "$PWD/operator" "$out"
  chmod 0555 "$out/operator32" "$out/admission32"
  (cd "$out" && sha256sum operator32 admission32)
  ;;
agent)
  python3 -I -B "$lab/agent/assemble.py" "$PWD/agent32"
  cd agent32
  echo '396ae4bc3d840146e87bcb5bcd956450359a65ef1250e311c823fe38c7c04237  SHA256SUMS' | sha256sum --quiet -c -
  sha256sum --strict --quiet -c SHA256SUMS
  python3 -I -B "$lab/pilot/overlay.py" agent
  gofmt -w main.go scope.go retire.go pilot32*.go
  "$CLANG" --version
  sh build.sh "$out"
  go vet -buildvcs=false -mod=readonly ./...
  chmod 0500 "$out/trg-agent"
  chmod 0400 "$out/trg31.o"
  (cd "$out" && sha256sum trg-agent trg31.o)
  ;;
*) exit 64 ;;
esac
