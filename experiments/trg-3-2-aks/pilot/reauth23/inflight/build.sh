#!/usr/bin/env bash
# $1 is a clean C21 agent context; $2 is an unused absolute directory.
set -euo pipefail
export CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local
here=$(cd "$(dirname "$0")" && pwd)
bash "$here/../sync21/build.sh" "$1" "$2"
python3 -IB "$here/extend.py" "$2"
cd "$2/driver"
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$2/image/validate" .
cd "$2/image"
sha256sum *
