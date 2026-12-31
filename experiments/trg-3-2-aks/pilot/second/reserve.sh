#!/bin/bash
# Azure command attachments are private. No Secret input.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
[[ $# == 1 && ( $1 == reserve || $1 == read ) ]]
sha256sum --quiet -c SEED_SHA256SUMS
k(){ kubectl --request-timeout=16s "$@"; }
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
if [[ $1 == reserve ]];then
  bash scope.sh >/dev/null
  k create --dry-run=server -f create-only.json -o name >&2
  k create -f create-only.json -o name >&2
fi
# If create was interrupted, incomplete inventories fail. Never adopt a pre-existing homonym.
work=$(mktemp -d)
k get -f create-only.json -o json |jq -ce '
 select((.items|length)==6 and all(.items[];.metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-09"
 and .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0))|
 {kind:"List",items:[.items[]|del(.metadata.managedFields)]}' > "$work/created.json"
for ns in trg31-system trg31-controls;do
 k -n "$ns" get deployment -o json |jq -ce '[.items[]|del(.metadata.managedFields)]' > "$work/$ns.rows"
done
jq -sce 'add|select(length==6)|{kind:"List",items:.}' "$work/"*.rows > "$work/idle.json"
tar cf - -C "$work" created.json idle.json |base64 -w0
echo
