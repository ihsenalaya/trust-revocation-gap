#!/bin/bash
set -euo pipefail
export CGO_ENABLED=0 GOWORK=off TRG32_JOURNAL_NAME=trg32-pilot-c-21
lab="$(cd "$(dirname "$0")" && pwd)"
src=$(realpath "$1")
mkdir "$2"
out=$(realpath "$2")
mkdir "$out/image"
cp -R "$src" "$out/agent32"
cd "$out/agent32"
python3 -IB "$lab/../revoke32/stage.py"
python3 -IB "$lab/../revoke34/project34.py"
python3 -IB "$lab/../revoke35/project35.py" agent
python3 -IB "$lab/project36.py" agent
gofmt -w lookup*.go guard*.go api.go agent32.go parallel*.go main.go watch.go watch_test.go
go test -mod=readonly -buildvcs=false ./...
go vet -mod=readonly -buildvcs=false ./...
"$CLANG" -O2 -g -Wall -Werror -fdebug-prefix-map="$PWD"=. -target bpfel -c guard.c -o "$out/image/trg31.o"
h=$(sha256sum "$out/image/trg31.o"|cut -d' ' -f1)
opts=(-mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.objectSHA=$h")
go build "${opts[@]}" -o "$out/production" .
cp -R . "$out/isolated"
cd "$out/isolated"
sed -i 's/^func main() {/func originalMain() {/' main.go
# Only the disposable lab entry point. No interaction with live pilot journals.
sed -i '/^import "os"/d;s/^var idleSuffix32 = .*/var idleSuffix32 = "-isolated"/' scope_idle32.go
python3 -IB "$lab/../revoke33/project.py"
cp "$lab"/../revoke33/{inspect,inspect_test,native}.go .
python3 -IB "$lab/../revoke35/project35.py" pilot
python3 -IB "$lab/project36.py" pilot
gofmt -w publish.go exercise.go inspect*.go native.go
go test -mod=readonly -buildvcs=false -run RV ./...
go vet -mod=readonly -buildvcs=false ./...
go build "${opts[@]}" -o "$out/image/exercise" .
cp "$lab"/../revoke33/{probes.py,Dockerfile} "$out/image/"
cd "$out"
sha256sum production image/*
