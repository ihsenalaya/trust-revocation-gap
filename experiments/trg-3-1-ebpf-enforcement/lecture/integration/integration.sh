#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")"&&pwd -P)"
op="$(cd "$1"&&pwd -P)"
assets="$(cd "${KUBEBUILDER_ASSETS:?}"&&pwd -P)"
overlay="$here/../controller"
crd=config/crd/bases/trust.trustgap.io_artifacttrustassessments.yaml
(
 cd "$op"
 sha256sum --quiet -c "$overlay/base.sha256"
 echo "47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe  $crd" | sha256sum --quiet -c -
)
(
 cd "$assets"
 sha256sum --quiet -c - <<'PINS'
84c8a3a97a2685ff31d6aacf9eb4f196a676803e0e06193298d253e257dcb4a5  etcd
73c9888dbc92647ac6767d6b5f17bb035542fc7744cc332424c69d0f689d711e  kube-apiserver
0e03ab096163f61ab610b33f37f55709d3af8e16e4dcc1eb682882ef80f96fd5  kubectl
PINS
)
[[ "$(df -Pm "${TMPDIR:?}" | awk 'END{print $4}')" -gt 780 ]] || { echo "insufficient space" >&2; exit 64; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
(cd "$op" && cut -c67- "$overlay/base.sha256" | xargs cp --parents -t "$work" && cp --parents -t "$work" "$crd")
gopath="$(go env GOPATH)"
cd "$work"
mkdir home tmp
sha256sum --quiet -c "$overlay/base.sha256"
patch --batch -s --fuzz=0 -p1 < "$overlay/integration.patch"
cp "$overlay"/{trg31.go,trg31_effects.go,trace31.go,metrics31.go} "$here"/integration_test.go internal/controller/
env -i HOME="$work/home" TMPDIR="$work/tmp" PATH="$PATH" GOPATH="$gopath" GOCACHE="${GOCACHE:?}" GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOMAXPROCS=2 GOMEMLIMIT=750MiB KUBECONFIG=/dev/null NO_PROXY='*' USE_EXISTING_CLUSTER=false KUBEBUILDER_ASSETS="$assets" TRG31_ENVTEST=isolated \
 go test -buildvcs=false -mod=readonly -count=1 -timeout=90s -run '^TestIsolatedBC31$' -v ./internal/controller
