#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
cd /recipe
sha256sum fetch.py inputs.sha256 agent.sh toolchain.sh mirror*.go
cd /parent
grep '  enforcer/' /recipe/inputs.sha256 | sha256sum --quiet -c -
cp -r enforcer /work
cd /work
test "$(grep -Fc 'if err != nil || !cfg.valid() {' policy.go)" = 1
sed -i 's/if err != nil || !cfg.valid() {/if err != nil || !cfg.valid() || !authorizedMirror(cfg,os.Getenv("TRG_BG_REGISTRY")) {/' policy.go
grep -Fq 'authorizedMirror(cfg,' policy.go
cp /recipe/mirror*.go .
gofmt -w policy.go mirror*.go
export LD_LIBRARY_PATH=/tools/usr/lib/x86_64-linux-gnu:/tools/lib/x86_64-linux-gnu:/tools/usr/lib/llvm-15/lib
export CLANG=/tools/usr/lib/llvm-15/bin/clang
"$CLANG" --version
sha256sum *.go *.c go.mod go.sum build.sh > /recipe/start.sha256
sh build.sh /out
sh build.sh /repeat
for artifact in trg-agent trg31.o trg31r.o; do cmp /out/"$artifact" /repeat/"$artifact"; done
for obj in trg31 trg31r; do
  TRG31_TEST_ELF="/out/$obj.o" go test -buildvcs=false -mod=readonly -count=1 -timeout=90s -v ./... | tee "/out/$obj.log"
  if grep -qE '^--- (FAIL|SKIP):' "/out/$obj.log"; then exit 70; fi
  test "$(grep -c '^--- PASS: ' "/out/$obj.log")" = 19
done
go vet -buildvcs=false -mod=readonly ./...
sha256sum --quiet -c /recipe/start.sha256
cd /out
chmod 0500 trg-agent
chmod 0400 trg31.o trg31r.o
sha256sum /recipe/start.sha256 trg-agent trg31.o trg31r.o
echo "TRG_BG agent tests=19 per_elf=2 recompilation=identical kernel_load=not_run"
