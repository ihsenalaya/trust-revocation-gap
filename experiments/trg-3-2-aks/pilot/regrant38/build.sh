#!/bin/bash
set -euo pipefail
export CGO_ENABLED=0 GOWORK=off TRG32_JOURNAL_NAME=trg32-pilot-c-21
lab=$(cd "$(dirname "$0")" && pwd)
src=$(realpath "$1")
out=$(realpath "$2")
mkdir "$out/image"
test ! -e "$out/isolated"
cp -R "$src/isolated" "$out/"
cp "$src/image/"{trg31.o,probes.py,Dockerfile} "$out/image/"
python3 -IB "$lab/probes_patch.py" "$out/image/probes.py"
cd "$out/isolated"
if [[ ${3:-serial} == fast ]];then python3 -IB "$lab/parallel38.py";else python3 -IB "$lab/stage.py";fi
gofmt -w native.go watch.go exercise.go parallel.go parallel_test.go
go test -mod=readonly -buildvcs=false -run 'RV|Withdrawals32|38|Withdraw34' ./...
go vet -mod=readonly -buildvcs=false ./...
h=$(sha256sum ../image/trg31.o|cut -d' ' -f1)
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.objectSHA=$h" -o ../image/exercise .
cd ../image
sha256sum *
