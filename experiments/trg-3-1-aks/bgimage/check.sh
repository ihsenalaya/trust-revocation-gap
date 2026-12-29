#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
cd /recipe
test "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = linux/amd64
test "$(go env GOVERSION)" = go1.27.5
sha256sum fetch.py overlay.py inputs.sha256 registry.go registry_test.go render_tests.py check.sh
export TRG_BG_REGISTRY=fixture.azurecr.io TRG_BG_TEST_DIR=/work KUBECONFIG=/dev/null USE_EXISTING_CLUSTER=false
unset KUBERNETES_SERVICE_HOST KUBERNETES_SERVICE_PORT
python3 -I -B -S overlay.py /parent /work
python3 -I -B -S /work/control/test_render.py -v
python3 -I -B -S /work/deploy/test_render.py -v
python3 -I -B -S render_tests.py /work -v
mkdir /out /verify
cd /work/operator
sha256sum --quiet -c /work/control/base.sha256
go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
gofmt -w cmd/bg/*.go
sha256sum cmd/bg/*.go go.mod go.sum /work/{control,deploy}/*.py > /out/inputs.sha256
go test -count=1 -trimpath -mod=readonly -buildvcs=false -timeout=90s -v ./cmd/bg | tee /out/tests.log
for test in TestRuleSignature TestRuleActions TestRuleFlags TestACRRegistry TestACRHelper TestACRReplay TestACRRendered; do
  grep -q "^--- PASS: ${test} (" /out/tests.log
done
if grep -qE '^--- (FAIL|SKIP):' /out/tests.log; then exit 70; fi
cp go.mod go.sum /verify/
go mod verify -modfile=/verify/go.mod
go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid=" -o /out/trg-bg ./cmd/bg
go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid= -X main.onlyGate=1" -o /out/trg-bg-gate ./cmd/bg
sha256sum --quiet -c /out/inputs.sha256
cd /out
chmod 0555 trg-bg trg-bg-gate
if cmp -s trg-bg trg-bg-gate; then exit 72; fi
sha256sum inputs.sha256 trg-bg trg-bg-gate
echo "TRG_BG control tests=$(grep -c '^--- PASS: ' tests.log) api=fake loopback_http=recorder"
