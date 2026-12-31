#!/usr/bin/env bash
# Run from a Linux build environment with the C21 Go module cache available.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
src=$(realpath "$1")
out=$(realpath -m "$2")
[[ ! -e "$out" && ! -L "$out" ]] || exit 65
export CGO_ENABLED=0 GOWORK=off GOENV=off GOTOOLCHAIN=local GOFLAGS= GOOS=linux GOARCH=amd64 GOAMD64=v1 GOPROXY=off GOSUMDB=off
[[ "$(go env GOVERSION)" = go1.27.5 ]]
(cd "$src" && sha256sum --quiet --strict -c SHA256SUMS)
root="$src/src/trg-3-2-aks"
parent="$src/src/trg-3-1-ebpf-enforcement/lecture"
pins="$parent/controller/base.sha256"
(cd "$parent" && echo 'ab1805ff64697c4d782206bfa5f1c3568e38ebadd961237dd87e6c110ff6cc73  SHA256SUMS'|sha256sum --quiet -c - && grep -E '  (controller|admission)/' SHA256SUMS |sha256sum --quiet -c -)
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
(cd "$src/operator" && cut -c67- "$pins"|xargs cp --parents -t "$d")
cd "$d"
sha256sum --quiet -c "$pins"
touch .private-stage
cp "$root/controller/prepared/internal/controller/artifacttrustassessment_controller.go" internal/controller/
cp "$root/controller/prepared/internal/collector/controlledevidence.go" internal/collector/
sha256sum --quiet -c "$root/controller/prepared/PATCHED.sha256"
cp "$parent"/controller/{trace31.go,metrics31.go,trg31.go,trg31_effects.go,trg31_test.go} internal/controller/
mkdir cmd/trg32
cp "$parent"/admission/*.go cmd/trg32/
go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
python3 -IB "$root/controller/overlay.py" stage
python3 -IB "$root/pilot/overlay.py" guard
python3 -IB "$root/pilot/renewal3/renewal3.py" control
python3 -IB "$root/pilot/scope_idle32.py" control
python3 -IB "$root/pilot/permit.py" control
case "${3:-native}" in
  native) ;;
  fast) python3 -IB "$here/fast.py" ;;
  *) echo "expected native or fast" >&2; exit 64 ;;
esac
export TRG32_JOURNAL_NAME=trg32-pilot-c-21
go test -buildvcs=false -mod=readonly -count=1 -run '^TestTRG32' ./internal/fence32 ./internal/controller
cp "$here/control.go" internal/controller/experiment38.go
cp "$here/control_test.go" internal/controller/experiment38_test.go
mkdir cmd/regrant38
cat >cmd/regrant38/main.go <<'END'
package main
import "github.com/ihsenalaya/trust-revocation-gap/operator/internal/controller"
func main() {controller.RunRegrant38()}
END
python3 -IB - <<'PY'
from pathlib import Path
p=Path("internal/controller/scope_idle32.go")
s=p.read_text()
a='default: panic("unbound journal")'
assert s.count(a)==1
p.write_text(s.replace(a,'''default:
 if journal==os.Getenv("RUN") && len(journal)>0 { return "-"+journal }
 panic("unbound journal")''').replace('suffixIdle32(os.Getenv("TRG32_JOURNAL_NAME"))','suffixIdle32(os.Getenv("RUN"))'))
PY
gofmt -w internal/controller/*.go internal/fence32/*.go internal/collector/controlledevidence.go
RUN=trg32-rx-a381a go test -buildvcs=false -mod=readonly -count=1 -run '^TestRegrant38' ./internal/controller
go build -trimpath -buildvcs=false -mod=readonly -ldflags '-s -w' -o operator ./cmd/regrant38
mkdir -p "$(dirname "$out")"
install -m 755 operator "$out"
sha256sum "$out"
