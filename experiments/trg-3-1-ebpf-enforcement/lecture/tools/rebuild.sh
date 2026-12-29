#!/usr/bin/env bash
# Ne contacte ni Docker ni Kubernetes. Les clés locales jetables restent privées.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")/.." && pwd)
op=$(cd "$1" && pwd)
mkdir -m 700 "$2"
out=$(cd "$2" && pwd)
: "${CLANG:?compiler capable de produire bpfel}"
export CGO_ENABLED=0 GOMAXPROCS=2 GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly
cd "$here"
(cd "$op" && sha256sum --quiet -c "$here/controller/base.sha256")
python3 -B deploy/bootstrap.py checks/images.json "$out/private"
export TRG31_TEST_DIR="$out/templates"
mkdir "$TRG31_TEST_DIR"
for m in A B C; do
 python3 -I -B deploy/render.py "$out/private/settings.json" "$m" quarantine test-worker test-worker2 "$TRG31_TEST_DIR/$m"
done
bash controller/build.sh "$op" "$out/BC"
bash admission/build.sh "$op" "$out/util"
sh agent/build.sh "$out/agent"
(cd agent && go vet -buildvcs=false -mod=readonly ./...)
(cd "$out" && sha256sum -c "$here/checks/ELF.sha256")
python3 -I -B deploy/oci.py "$out" "$out/util" "$out/agent" "$out/layout" >"$out/images.json"
cmp checks/images.json "$out/images.json"
python3 -I -B deploy/test_layout.py "$out/layout" "$out/images.json" --loopback
echo "Construction locale concordante. Admission terrain distincte."

