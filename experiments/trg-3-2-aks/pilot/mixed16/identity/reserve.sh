#!/bin/bash
# Private attachment. Never GET/List a Secret, never return Secret data.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
[[ $# == 1 && ( $1 == reserve || $1 == read ) ]]
sha256sum --quiet -c SEED_SHA256SUMS
k(){ kubectl --request-timeout=16s "$@"; }
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
run=$(jq -er '.scope|select(.=="trg32-pilot-c-16" or .=="trg32-pilot-c-17")' basis.json)
work=$(mktemp -d)
if [[ $1 == reserve ]];then
  bash scope.sh before
  k create --dry-run=server -f create-only.json -o name >/dev/null
  k create --dry-run=server -f 05-private.json -o name >/dev/null 2>"$work/secret-errors" || { echo 'immutable keys dry-run failed' >&2; exit 1; }
  k create -f 05-private.json -o name >/dev/null 2>"$work/secret-errors" || { echo 'key creation incomplete, reconcile before retry' >&2; exit 1; }
  k create -f create-only.json -o name >"$work/creation"
  [[ $(wc -l < "$work/creation") == 7 ]]
fi
# read is only for a transport failure after a confirmed create. Never overwrite.
k get -f create-only.json -o json |jq -ce --arg run "$run" '
 select((.items|length)==7 and all(.items[];.metadata.labels["trg32.io/pilot"]==$run
 and .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0))|
 {kind:"List",items:[.items[]|del(.metadata.managedFields)]}' > "$work/created.json"
for ns in trg31-system trg31-controls;do
 k -n "$ns" get deployment -o json |jq -ce '[.items[]|del(.metadata.managedFields)]' > "$work/$ns.rows"
done
jq -sce 'add|select(length==6)|{kind:"List",items:.}' "$work/"*.rows > "$work/idle.json"
tar cf - -C "$work" created.json idle.json |base64 -w0
echo
