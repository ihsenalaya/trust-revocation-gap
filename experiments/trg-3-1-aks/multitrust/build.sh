#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Linux CI, never run in the developer workspace. Input is a read-only parent tree.
set -euo pipefail
umask 077
[[ "$#" = 2 ]] || { echo "usage: build.sh ROOT NEW_OUTPUT" >&2; exit 64; }
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS= GOOS=linux GOARCH=amd64 GOAMD64=v1
export KUBECONFIG=/dev/null USE_EXISTING_CLUSTER=false
unset TRG31_PLAN TRG31_BACKEND TRG31_CILIUM KUBERNETES_SERVICE_HOST KUBERNETES_SERVICE_PORT
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$1" && pwd -P)
dest=$(realpath -m "$2")
src="$root/experiments/trg-3-1-ebpf-enforcement/lecture"
parent=19d3b7bb60a951c29bf20e89963715da3588b602
[[ "${TRG_GIT_SHA:-$parent}" = "$parent" && "$dest" != "$root" && "$dest" != "$root/"* && ! -e "$dest" && ! -L "$2" ]] || exit 65
[[ "$(go env GOVERSION)" = go1.27.5 ]] || { echo 'Go 1.27.5 required' >&2; exit 66; }
(cd "$src" && sha256sum --quiet -c - <<'PIN'
e5d1715e90056dfa943ea19962142b24aa72fa4f782eecc8d153350ac03dbed6  deploy/render.py
ce08681175cb14b29e53c46942337856e7b2d91144ab85c646f916dd9055773f  admission/guard.go
c803151817ccbb7ed4a338f268dd58fd10238a90a1ef888c7bcf544959119156  admission/guard_test.go
e2533fa420eafcd0cc6e0bf4f8b9bc520db3edc1e25ab478eaaa70de4ad377d6  admission/render_test.go
b294da389856e151d20f5a9f841727322d3983e2bc4938274536d3863983f813  admission/source.go
84b7339de1ff7cc75bcd80a3488f0d001d00b510f864cfe9999b018c188f7bbc  controller/base.sha256
0d8cd98bfd1cee1d2f9ff5e18053311ed060053d3afd35f3001a8ae4f4f421a5  controller/integration.patch
7af19967adc3ab1a0f3f9cc010d5767e4bf0deb7329d0319822b4fb90c7a0789  controller/metrics31.go
024495deefada6c4c936fbb35b08735e46eb4bc0322468fad4cd1850346b7bc4  controller/trace31.go
29469c984e6a1bcac023828d8db7d3e34d9d8823f397845d9ac839f0b41ccaca  controller/trg31.go
2375c1859e3ddd5a1401dd816d4e05aa3c3d9f715cb43abde0da7eecd4b0307b  controller/trg31_effects.go
ac5ee1d2bc0c6842f394ffd73ca9c38475619a50a0ec2a92519b6639b4df0c6d  controller/trg31_test.go
PIN
)
mkdir -m 700 -- "$dest"
work="$dest/source"
mkdir "$work"
(cd "$root/operator" && sha256sum --quiet -c "$src/controller/base.sha256" && cut -c67- "$src/controller/base.sha256" | xargs cp --parents -t "$work")
cd "$work"
sha256sum --quiet -c "$src/controller/base.sha256"
if command -v patch >/dev/null; then
  patch --batch -s --fuzz=0 -p1 < "$src/controller/integration.patch"
else
  # The SCM base image contains git but does not guarantee GNU patch.
  git apply --check "$src/controller/integration.patch"
  git apply "$src/controller/integration.patch"
fi
cp "$src/controller"/{trg31.go,trg31_effects.go,trg31_test.go,metrics31.go,trace31.go} internal/controller/
mkdir internal/fleet cmd/trg31
cp "$src/admission"/{guard.go,guard_test.go,render_test.go,source.go} cmd/trg31/
export TRG31_TEST_DIR="$dest/fixtures"
python3 -I -B -S "$here/overlay.py" "$src/deploy/render.py"
cp "$here/fleet"/*.go internal/fleet/
cp "$here/admission"/*.go cmd/trg31/
cp "$here/controller"/*.go internal/controller/
gofmt -w internal/fleet/*.go internal/controller/{trg31,multi*}.go cmd/trg31/{guard,multi*}.go
# The upstream fake Kubernetes client needs the json-patch v4 entries already in go.sum.
go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
(cd "$here" && sha256sum -- build.sh overlay.py inventory.py */*.go) > "$dest/overlay.sha256"
sha256sum go.mod go.sum > "$dest/module.sha256"
go test -trimpath -count=1 -mod=readonly -buildvcs=false -timeout=5m -v ./internal/fleet ./internal/controller ./cmd/trg31 | tee "$dest/tests.log"
sha256sum --quiet -c "$dest/module.sha256"
go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid=" -o "$dest/trg-controller" ./cmd
go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid=" -o "$dest/trg-admission" ./cmd/trg31
(cd "$here" && sha256sum --quiet -c "$dest/overlay.sha256")
(cd "$dest" && sha256sum trg-controller trg-admission > binaries.sha256 && cat binaries.sha256)
