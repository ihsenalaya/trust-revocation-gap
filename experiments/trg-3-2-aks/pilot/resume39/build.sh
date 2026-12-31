#!/bin/bash
set -euo pipefail
export CGO_ENABLED=0 GOWORK=off TRG32_JOURNAL_NAME=trg32-pilot-c-21
lab=$(cd "$(dirname "$0")" && pwd)
src=$(realpath "$1")
out=$(realpath "$2")
test ! -e "$out/isolated"
mkdir "$out/image"
cp -R "$src/isolated" "$out/"
cp "$src/image/"{trg31.o,Dockerfile} "$out/image/"
cd "$out/isolated"
python3 -IB "$lab/agent39.py"
gofmt -w native.go exercise.go notify39.go
go test -mod=readonly -buildvcs=false -run 'RV|Withdrawals32|38|Withdraw34' ./...
go vet -mod=readonly -buildvcs=false ./...
h=$(sha256sum ../image/trg31.o|cut -d' ' -f1)
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.objectSHA=$h" -o ../image/exercise .
sha256sum ../image/exercise
