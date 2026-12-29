#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compile and inspect only. No live agent, standalone observer, attachment or cluster.
set -euo pipefail
umask 077
cd /recipe
sha256sum agent.sha256 prepare.sh check.sh collect.go collect_test.go
cd /agent
sha256sum --quiet -c /recipe/agent.sha256
export LD_LIBRARY_PATH=/tools/usr/lib/x86_64-linux-gnu:/tools/lib/x86_64-linux-gnu:/tools/usr/lib/llvm-15/lib
# Execute the upstream user-space C fixture, Go tests (with ELF) and build as written.
sh build.sh /out
sh build.sh /repeat
cmp /out/trg-agent /repeat/trg-agent
cmp /out/trg31.o /repeat/trg31.o
sha256sum --quiet -c /recipe/agent.sha256
mkdir collect
cp /recipe/collect*.go collect/
TRG31_TEST_ELF=/out/trg31.o go test -buildvcs=false -mod=readonly -count=1 -timeout=90s -v ./... | tee /recipe/tests.log
go vet -buildvcs=false -mod=readonly ./...
if grep -qE '^--- (FAIL|SKIP):' /recipe/tests.log; then exit 70; fi
for test in TestTransitionRenewRevoke TestDenialMatrix TestRecovery TestReuse TestScope TestNoRuntimeSubstitution TestRetire TestMetricsNoSocket TestCompiledObject TestStagedApproval TestChannelFence TestCollectSchema TestCollectBound TestCollectOrder TestCollectReset; do
  grep -q "^--- PASS: ${test} (" /recipe/tests.log
done
mkdir /verify
cp go.mod go.sum /verify/
go mod verify -modfile=/verify/go.mod
go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid=" -o /out/trg-collect ./collect
sha256sum --quiet -c /recipe/agent.sha256
cd /out
chmod 0500 trg-agent
chmod 0400 trg31.o
chmod 0555 trg-collect
sha256sum trg-agent trg31.o trg-collect
echo "TRG31_AGENT tests=$(grep -c '^--- PASS: ' /recipe/tests.log) elf_rebuilt=identical kernel_load=not_run"
