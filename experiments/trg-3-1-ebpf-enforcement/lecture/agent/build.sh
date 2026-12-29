#!/bin/sh
set -eu
umask 077
export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
out=$1
mkdir -m 700 -- "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")"
"$CLANG" -O2 -g -Wall -Werror -fdebug-prefix-map="$PWD"=. -target bpfel -c guard.c -o "$out/trg31.o"
h=$(sha256sum "$out/trg31.o" | cut -d ' ' -f1)
cc -O2 -Wall -Werror -std=c11 guard_test.c -o "$out/check-guard"
"$out/check-guard"
echo 'guard.c · native helper fixtures passed'
TRG31_TEST_ELF="$out/trg31.o" go test -count=1 -mod=readonly ./...
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.objectSHA=$h" -o "$out/trg-agent" .
(cd "$out" && sha256sum trg-agent trg31.o)
