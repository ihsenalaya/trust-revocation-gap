#!/usr/bin/env bash
# $1 = checkout/operator du code TRG 796b068. Ne produit rien dans le checkout.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
source_tree=$(cd "$1" && pwd)
temp=$(mktemp -d)
mkdir "$temp/module"
cd "$temp/module"
for list in "$here"/native.sha256 "$here"/../p5/native.sha256;do
 while read -r hash file;do
  case "$file" in internal/*|api/*|go.mod|go.sum) ;; *) exit 3;; esac
  case "$file" in *..*) exit 3;; esac
  mkdir -p "$(dirname "$file")"
  cp "$source_tree/$file" "$file"
 done < "$list"
 sha256sum --quiet -c "$list"
done
cp "$here"/{action,guard}_test.go internal/controller/
cp "$here/../p5/contradiction_test.go" internal/scheduling/
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOMAXPROCS=3
go version
# La dépendance du client en mémoire est déjà épinglée dans go.sum.
go mod edit -require=github.com/evanphx/json-patch@v4.12.0+incompatible
go test -vet=off -count=1 -v -run '^TestTransitionContract$' ./internal/controller > "$temp/out"
go test -count=1 -v ./internal/scheduling > "$temp/slots"
grep RESULT "$temp/out" | sed 's/.*RESULT //' > "$temp/actions"
grep 'rate=' "$temp/slots" > "$temp/loads"
cmp "$temp/actions" "$here/recus.txt"
cmp "$temp/loads" "$here/../p5/calcul.txt"
echo 'Go · huit scénarios et huit débits théoriques reproduits'
