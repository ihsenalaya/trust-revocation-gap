#!/usr/bin/env bash
# Entrée 1, module historique. Entrée 2, assets de confiance déjà vérifiés.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
orig=$(cd "$1" && pwd)
export KUBEBUILDER_ASSETS=$(cd "$2" && pwd)
export USE_EXISTING_CLUSTER=false KUBECONFIG=/dev/null GOPROXY=off GOWORK=off GOTOOLCHAIN=local
unset TEST_ASSET_ETCD TEST_ASSET_KUBE_APISERVER TEST_ASSET_KUBECTL
for x in etcd kube-apiserver kubectl;do test -x "$KUBEBUILDER_ASSETS/$x";done
work=$(mktemp -d)
cd "$work"
cp -R "$orig"/{api,cmd,internal,config,go.mod,go.sum} .
echo '71bdbd103e72830004909eb00ba50da6b33ce71a202dbce55c1901f41dbc2c20  internal/trust/appraisal_test.go' | sha256sum --check
# Isolate the original expression on the deterministic boundary.
python3 -I -B - <<'PY'
from pathlib import Path
src=Path('internal/trust/appraisal_test.go')
s=src.read_text().split('func TestP1DetectionBound',1)[1]
s=s.split('if err := quick.Check',1)[0]
Path('internal/trust/counterexample_test.go').write_text('package trust\nimport ("time";"testing")\nfunc TestCounterexample'+s+'f(65535,65535,255,65535)\n}\n')
PY
rc=0
go test -count=1 -mod=readonly -run '^TestCounterexample$' ./internal/trust >counterexample.log 2>&1 || rc=$?
test "$rc" = 1
grep 'panic: runtime error: integer divide by zero' counterexample.log
# Preserve the generated failing case outside the test compilation path.
mv internal/trust/counterexample_test.go counterexample.txt
patch --batch --fuzz=0 -p1 < "$here/bound.patch"
go test -count=1 -buildvcs=false -mod=readonly ./internal/...
