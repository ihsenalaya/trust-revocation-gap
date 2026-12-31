#!/usr/bin/env bash
# Input is the agent context made by reauth21/build_roles.py, never the active pilot.
set -euo pipefail
export TRG32_JOURNAL_NAME=trg32-pilot-c-21 CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local
here=$(cd "$(dirname "$0")" && pwd)
[[ $# == 2 && -f $1/compile.sh && $2 = /* && ! -e $2 && $(go env GOVERSION) = go1.27.5 ]]
mkdir -m 700 "$2"
cp -R "$1" "$2/agent"
cd "$2/agent"
# Keep the C21 source checks, placement and timing. Apply ONLY the publication fence.
awk '/^  "\$CLANG" --version/{print "  ;;\nesac";exit}1' compile.sh > project.sh
bash project.sh agent "$2/out"
cd agent32
python3 -IB "$here/../stage.py"
gofmt -w main.go agent32.go permit_agent.go publication23*.go
go test -mod=readonly -buildvcs=false ./...
go vet -mod=readonly -buildvcs=false ./...
go build -mod=readonly -buildvcs=false -trimpath -o "$2/full-agent" .
python3 -IB "$here/../test_publication.py"
mkdir "$2/image" "$2/driver"
cp go.mod go.sum publication23.go "$2/driver/"
python3 -IB "$here/extract.py" "$2"
cd "$2/driver"
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$2/image/validate" .
cd "$2/image"
sha256sum Dockerfile validate operations.py reader.py
