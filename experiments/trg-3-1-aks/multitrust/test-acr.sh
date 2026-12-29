#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# ACR build stage only. No cluster, no runtime credentials.
set -euo pipefail
umask 077
cd /extension
test "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" = linux/amd64
test "$(go env GOVERSION)" = go1.27.5
bash /extension/build.sh /parent /out
# Verify every compiled module against go.sum and check that all key tests ran.
cd /out/source
# Resolve auxiliary go.mod checksums in an isolated pair. Go may need
# additional transitive metadata to verify the downloaded module cache.
mkdir /out/verification
cp go.mod go.sum /out/verification/
go mod verify -modfile=/out/verification/go.mod
sha256sum --quiet -c /out/module.sha256
cd /out
for test in TestMultiWaveMatrix TestMultiSignedAudit TestMultiSignedEighty TestMultiPartialFailure TestAuditWithheldOnChangedIdentity TestMultiGate TestTRG31QuarantineCreateOutage TestRenderedDeployment TestPriorityAndStarvation TestMultiGetBudget TestMultiKubeBudget TestNominalP5; do
  grep -q "^--- PASS: ${test} (" tests.log
done
if grep -qE '^--- (FAIL|SKIP):' tests.log; then exit 70; fi
mkdir -m 755 receipts
# Archive only the enumerated operator inputs and the generated source tree.
# The receipts target is separate from the minimal deployment images.
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u=rwX,g=rX,o=rX' \
   -C /parent -cf - operator experiments | gzip -n > receipts/operator.tar.gz
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u=rwX,g=rX,o=rX' \
   -C /out -cf - source | gzip -n > receipts/assembled.tar.gz
cp -- module.sha256 overlay.sha256 binaries.sha256 tests.log receipts/
printf '%s\n' "$TRG_GIT_SHA" > receipts/parent
(cd /extension && sha256sum build.sh test-acr.sh fetch.py inventory.py overlay.py */*.go) > receipts/extension.sha256
(cd receipts && sha256sum * > ../receipts.sha256)
cp receipts.sha256 receipts/
chmod 0555 trg-controller trg-admission
chmod 0444 receipts/*
sha256sum --quiet -c binaries.sha256
cat receipts.sha256
echo "TRG31_MULTITRUST tests=$(grep -c '^--- PASS: ' tests.log) parent=$TRG_GIT_SHA"
