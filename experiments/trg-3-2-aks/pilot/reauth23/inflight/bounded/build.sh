#!/usr/bin/env bash
# The input is an unmodified disposable image + driver prepared by ../build.sh.
set -euo pipefail
export TRG32_JOURNAL_NAME=trg32-pilot-c-21 CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local
here=$(cd "$(dirname "$0")" && pwd)
[[ "$2" = /* && ! -e "$2" && -f $1/driver/writer.go ]]
mkdir -p "$2/agent"
cp -R "$1/agent/agent32" "$2/agent/"
cp -R "$1/driver" "$1/image" "$2/"
python3 -IB "$here/stage.py" "$2"
cd "$2/agent/agent32"
gofmt -w publication23.go drain*.go main.go
go test -mod=readonly -buildvcs=false ./...
go vet -mod=readonly -buildvcs=false ./...
go build -mod=readonly -buildvcs=false -trimpath -o "$2/full-agent" .
cd "$2/driver"
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$2/image/validate" .
cd "$2/image"
sha256sum *
