#!/usr/bin/env bash
# build.sh /path/to/clean/operator [new-output-directory]
set -euo pipefail
umask 077
export CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOFLAGS= GOSUMDB=off
[[ $# == 1 || $# == 2 ]] || exit 64
here="$(cd "$(dirname "$0")" && pwd -P)"
orig="$(cd "$1" && pwd -P)"
parent="$(cd "$here/../../trg-3-1-ebpf-enforcement/lecture" && pwd -P)"
if [[ $# == 2 ]]; then
  out="$(realpath -m "$2")"
  [[ ! -e "$out" && ! -L "$out" && "$out" != "$orig/"* && "$out" != "$parent/"* ]] || exit 65
fi
(cd "$parent" && echo 'ab1805ff64697c4d782206bfa5f1c3568e38ebadd961237dd87e6c110ff6cc73  SHA256SUMS' | sha256sum --quiet -c - &&
  grep -E '  (controller|admission)/' SHA256SUMS | sha256sum --quiet -c -)
pins="$parent/controller/base.sha256"
(cd "$orig" && sha256sum --quiet -c "$pins")
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
(cd "$orig" && cut -c67- "$pins" | xargs cp --parents -t "$work")
cd "$work"
sha256sum --quiet -c "$pins"
touch .private-stage
patch --batch -s --fuzz=0 -p1 < "$parent/controller/integration.patch"
cp "$parent"/controller/{trace31.go,metrics31.go,trg31.go,trg31_effects.go,trg31_test.go} internal/controller/
mkdir cmd/trg32
cp "$parent"/admission/*.go cmd/trg32/
go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
go version
echo "3.1 regression baseline"
go test -buildvcs=false -mod=readonly -count=1 ./internal/controller ./cmd/trg32
python3 -I -B "$here/overlay.py" stage
gofmt -w internal/controller/*.go cmd/trg32/*.go internal/fence32/*.go internal/collector/controlledevidence.go
echo "3.2 scoped integration"
go test -buildvcs=false -mod=readonly -count=1 -run '^TestTRG32' -v ./internal/fence32 ./internal/controller ./cmd/trg32
go build -trimpath -buildvcs=false -mod=readonly -ldflags '-s -w' -o operator32 ./cmd
go build -trimpath -buildvcs=false -mod=readonly -ldflags '-s -w' -o admission32 ./cmd/trg32
sha256sum operator32 admission32
if [[ $# == 2 ]]; then
  mkdir "$out"
  install -m 700 operator32 admission32 "$out/"
fi
