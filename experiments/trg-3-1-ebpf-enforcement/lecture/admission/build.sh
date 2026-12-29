#!/usr/bin/env bash
# $1 original operator module, $2 new output directory
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$1" && pwd)
mkdir "$2"
out=$(cd "$2" && pwd)
build=$(mktemp -d)
mkdir -p "$build"/{api,internal/collector,internal/trust,cmd/trg31}
cp "$src"/go.{mod,sum} "$build/"
cp -r "$src/api/v1alpha1" "$build/api/"
cp "$src"/internal/collector/*.go "$build/internal/collector/"
cp "$src"/internal/trust/*.go "$build/internal/trust/"
cp "$here"/*.go "$build/cmd/trg31/"
cd "$build"
export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
go test -count=1 -mod=readonly -v ./cmd/trg31
go build -trimpath -buildvcs=false -mod=readonly -ldflags '-s -w' -o "$out/trg31" ./cmd/trg31
(cd "$out" && sha256sum trg31)
