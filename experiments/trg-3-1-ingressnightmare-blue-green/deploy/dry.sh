#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# $1 original operator, $2 new private directory
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")"&&pwd -P)
op=$(cd "$1"&&pwd -P)
assets=$(cd "${KUBEBUILDER_ASSETS:?}"&&pwd -P)
[[ "$(df -Pm "${TMPDIR:?}"|awk 'END{print $4}')" -gt 780 ]] || { echo "insufficient space" >&2; exit 65; }
out=$(realpath -m "$2")
[[ "$out" != "$op" && "$out" != "$op/"* && "$out" != "$(dirname "$here")/"* ]] || exit 66
mkdir "$out"
exec > >(tee "$out/console.log") 2>&1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$here"
sha256sum dry.sh dry_test.go dry_fixture.py render.py pki.py ../control/render.py ../control/base.sha256 ../checks/acr.json | tee "$out/start.sha256"
(cd "$assets"; sha256sum -c - <<'PINS'
84c8a3a97a2685ff31d6aacf9eb4f196a676803e0e06193298d253e257dcb4a5  etcd
73c9888dbc92647ac6767d6b5f17bb035542fc7744cc332424c69d0f689d711e  kube-apiserver
0e03ab096163f61ab610b33f37f55709d3af8e16e4dcc1eb682882ef80f96fd5  kubectl
PINS
)
(cd "$op" && sha256sum --quiet -c "$here/../control/base.sha256" && cp --parents go.mod go.sum config/crd/bases/trust.trustgap.io_artifacttrustassessments.yaml "$work/")
mkdir -p "$work/dry" "$work/home" "$work/tmp"
cp dry_test.go "$work/dry/"
/usr/bin/python3 -I -B dry_fixture.py "$work/dry/fixture.json" | tee "$out/hash.log"
gp=$(go env GOPATH)
cd "$work"
env -i HOME="$work/home" TMPDIR="$work/tmp" PATH="$PATH" GOPATH="$gp" GOCACHE="${GOCACHE:?}" GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOMAXPROCS=2 GOMEMLIMIT=750MiB KUBECONFIG=/dev/null NO_PROXY='*' USE_EXISTING_CLUSTER=false KUBEBUILDER_ASSETS="$assets" TRG_BG_TEST=dry go test -buildvcs=false -mod=readonly -count=1 -timeout=90s -run '^TestManifests$' -v ./dry | tee "$out/test.log"
cd "$here"
sha256sum --quiet -c "$out/start.sha256"
grep -hE '^(NORMALIZED_SHA256 |VALID |CONFIRMED |--- PASS: TestManifests |PASS$)' "$out/hash.log" "$out/test.log" > "$out/dry.txt"
grep -q '^CONFIRMED ' "$out/dry.txt"
echo 'OK dry'
