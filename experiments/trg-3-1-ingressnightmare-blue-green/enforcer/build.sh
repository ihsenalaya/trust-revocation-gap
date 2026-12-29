#!/bin/sh
set -eu
umask 077
export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
out=$1
mkdir -m 700 -- "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")"
for mode in trg31 trg31r; do
    set --
    if [ "$mode" = trg31r ]; then set -- -DOBSERVER; fi
    "$CLANG" -mcpu=v3 -O2 -g -Wall -Werror -fdebug-prefix-map="$PWD"=. -target bpfel "$@" -c guard.c -o "$out/$mode.o"
    cc -O2 -Wall -Werror -std=c11 "$@" guard_test.c -o "$out/check-$mode"
    "$out/check-$mode"
    echo "$mode · native helper fixtures passed"
    TRG31_TEST_ELF="$out/$mode.o" go test -buildvcs=false -count=1 -mod=readonly ./...
done
h=$(sha256sum "$out/trg31.o" | cut -d ' ' -f1)
r=$(sha256sum "$out/trg31r.o" | cut -d ' ' -f1)
test "$h" != "$r"
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.objectSHA=$h -X main.observerSHA=$r" -o "$out/trg-agent" .
(cd "$out" && sha256sum trg-agent trg31.o trg31r.o)
