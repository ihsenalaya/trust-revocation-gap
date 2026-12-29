#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Arguments: reference operator (read only), fresh private output.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")"&&pwd -P)
op=$(cd "$1"&&pwd -P)
assets=$(cd "${KUBEBUILDER_ASSETS:?}"&&pwd -P)
out=$(realpath -m "$2")
cd "$here"
[[ "$out" != "$op" && "$out" != "$op/"* && "$out" != "$(dirname "$here")/"* ]] || exit 66
[[ "$(df -Pm "${TMPDIR:?}"|awk 'END{print $4}')" -gt 780 ]] || exit 65
sha256sum --quiet -c freeze.sha256
(cd "$assets"; sha256sum --quiet -c - <<'PINS'
84c8a3a97a2685ff31d6aacf9eb4f196a676803e0e06193298d253e257dcb4a5  etcd
73c9888dbc92647ac6767d6b5f17bb035542fc7744cc332424c69d0f689d711e  kube-apiserver
0e03ab096163f61ab610b33f37f55709d3af8e16e4dcc1eb682882ef80f96fd5  kubectl
PINS
)
mkdir "$out"
exec > >(tee "$out/control.log") 2>&1
exec 8<"$here/CONTRAT.md"
flock -n 8 || exit 67
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
(cd "$op" && sha256sum --quiet -c "$here/../control/base.sha256" && cut -c67- "$here/../control/base.sha256" | xargs cp --parents -t "$work")
mkdir -p "$work/cmd/bg" "$work/home" "$work/tmp"
cp ../control/*.go bridge_test.go "$work/cmd/bg/"
gp=$(go env GOPATH)
img(){ /usr/bin/python3 -I -B -S -c 'import json,sys;k=sys.argv[1];r=json.load(open("../checks/acr.json"))["images"][k];assert r["manifest_verified"] and r["role"]==k;print("lab.invalid/"+k+"@"+r["digest"])' "$1"; }
gate=$(img control)
bench=$(img bench)
sha256sum freeze.sha256
date -u '+START %FT%T.%NZ'
/usr/bin/python3 -I -B -S - <<'PY'
import os, socket
from pathlib import Path
import runpy
ports = runpy.run_path("../traffic/spec.py")["PORTS"].values()
sockets = []
for port in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", port))
    sockets.append(s)
for p in Path("/proc").glob("[0-9]*/cmdline"):
    try:
        args = p.read_bytes().split(b"\0")
    except (PermissionError, ProcessLookupError, FileNotFoundError):
        continue
    if any(v.split(b"/")[-1] in (b"bench.py", b"serve.py", b"generator.py", b"kube-apiserver", b"etcd") for v in args):
        raise SystemExit("busy")
print("IDLE 4")
PY
/usr/bin/python3 -I -B -S ../traffic/bench.py prepare "$out/tls"
cd "$work"
sha256sum --quiet -c "$here/../control/base.sha256"
env -i HOME="$work/home" TMPDIR="$work/tmp" PATH="$PATH" GOPATH="$gp" GOCACHE="${GOCACHE:?}" GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOMAXPROCS=2 GOMEMLIMIT=750MiB KUBECONFIG=/dev/null NO_PROXY='*' USE_EXISTING_CLUSTER=false KUBEBUILDER_ASSETS="$assets" TRG_BG_TEST=bridge PRIVATE="$out" BENCH_SCRIPT="$here/../traffic/bench.py" GATE="$gate" BENCH="$bench" go test -buildvcs=false -mod=readonly -count=1 -timeout=180s -run '^TestBridge$' -v ./cmd/bg
cd "$here"
sha256sum --quiet -c freeze.sha256
date -u '+END %FT%T.%NZ'
echo 'OK bridge'
