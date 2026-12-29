#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Original operator directory, NEW output directory, build|envtest
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")"&&pwd -P)
op=$(cd "$1"&&pwd -P)
mode=${3:-build}
[[ "$mode" == build || "$mode" == envtest ]] || exit 64
[[ "$(df -Pm "${TMPDIR:?}"|awk 'END{print $4}')" -gt 780 ]] || { echo "insufficient space" >&2; exit 65; }
out=$(realpath -m "$2")
[[ "$out" != "$op" && "$out" != "$op/"* ]] || exit 66
mkdir "$out"
exec > >(tee "$out/console.log") 2>&1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
(cd "$here" && sha256sum -- *.go build.sh base.sha256 inspected.sha256) | tee "$out/start.sha256"
(cd "$op" && sha256sum --quiet -c "$here/base.sha256" -c "$here/inspected.sha256" && cut -c67- "$here/base.sha256" | xargs cp --parents -t "$work")
mkdir -p "$work/cmd/bg" "$work/home" "$work/tmp"
cp "$here"/*.go "$work/cmd/bg/"
gp=$(go env GOPATH)
cd "$work"
sha256sum --quiet -c "$here/base.sha256"
run=(env -i HOME="$work/home" TMPDIR="$work/tmp" PATH="$PATH" GOPATH="$gp" GOCACHE="${GOCACHE:?}" GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOMAXPROCS=2 GOMEMLIMIT=750MiB KUBECONFIG=/dev/null NO_PROXY='*' USE_EXISTING_CLUSTER=false)
if [[ "$mode" == build ]]; then
 "${run[@]}" CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w" -o "$out/trg-bg" ./cmd/bg
 (cd "$out" && sha256sum trg-bg)
 "${run[@]}" go test -buildvcs=false -mod=readonly -count=1 -run '^TestRule' -v ./cmd/bg
else
 assets=$(cd "${KUBEBUILDER_ASSETS:?}"&&pwd -P)
 (
 cd "$assets"
 sha256sum --quiet -c - <<'PINS'
84c8a3a97a2685ff31d6aacf9eb4f196a676803e0e06193298d253e257dcb4a5  etcd
73c9888dbc92647ac6767d6b5f17bb035542fc7744cc332424c69d0f689d711e  kube-apiserver
0e03ab096163f61ab610b33f37f55709d3af8e16e4dcc1eb682882ef80f96fd5  kubectl
PINS
 )
 "${run[@]}" KUBEBUILDER_ASSETS="$assets" TRG_BG_TEST=isolated go test -buildvcs=false -mod=readonly -count=1 -timeout=90s -run '^TestLoopbackBG$' -v ./cmd/bg
fi
(cd "$here" && sha256sum --quiet -c "$out/start.sha256")
echo "OK $mode"
