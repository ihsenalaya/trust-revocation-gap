#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOFLAGS= GOSUMDB=off
[ "$#" = 2 ] || { echo "usage: build.sh OPERATOR OUTPUT" >&2; exit 64; }
here="$(cd "$(dirname "$0")" && pwd -P)"
orig="$(cd "$1" && pwd -P)"
out="$(realpath -m "$2")"
dir="$(dirname "$out")"
[[ "$out" != "$dir/A" && "$out" != "$dir/A-t0" ]] || exit 65
for dest in "$out" "$dir/A" "$dir/A-t0"; do
  [[ "$dest" != "$orig/"* && ! -e "$dest" && ! -L "$dest" ]] || { echo "unexpected output" >&2; exit 65; }
done
mkdir -p "$(dirname "$out")"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
(cd "$orig" && sha256sum --quiet -c "$here/base.sha256")
for name in ref obs bc; do
  mkdir "$work/$name"
  (cd "$orig" && cut -c67- "$here/base.sha256" | xargs cp --parents -t "$work/$name")
  (cd "$work/$name" && sha256sum --quiet -c "$here/base.sha256")
done
static() {
 CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -buildvcs=false -o "$1" ./cmd
}
for name in ref obs; do
 cd "$work/$name"
 if [ "$name" = obs ]; then
  patch --batch -s --fuzz=0 -p1 < "$here/observation.patch"
  cp "$here/trace31.go" "$here/observation_test.go" internal/controller/
 fi
 static "$work/$name.bin"
 cp "$here/comparison_test.go" internal/controller/
 go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
 go test -buildvcs=false -mod=readonly -count=1 -run '^TestTRG31(Equivalence|ObservationScope)$' -v ./internal/controller | tee "$work/$name.log"
 grep '^equivalence ' "$work/$name.log" > "$work/$name.states"
 [ "$(wc -l < "$work/$name.states")" = 4 ]
done
cmp "$work/ref.states" "$work/obs.states"
cd "$work/bc"
patch --batch -s --fuzz=0 -p1 < "$here/integration.patch"
cp "$here"/{trace31.go,metrics31.go,trg31.go,trg31_effects.go,trg31_test.go} internal/controller/
static "$work/bc.bin"
go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
go test -buildvcs=false -mod=readonly -count=1 -run '^TestTRG31' -v ./internal/controller
install -m 700 "$work/ref.bin" "$dir/A"
install -m 700 "$work/obs.bin" "$dir/A-t0"
install -m 700 "$work/bc.bin" "$out"
(cd "$(dirname "$out")" && sha256sum "$(basename "$out")" A A-t0)
