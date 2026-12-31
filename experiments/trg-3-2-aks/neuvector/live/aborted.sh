#!/bin/bash
set -euo pipefail
doc=closed-channel.json
[[ $(sha256sum "$doc" | cut -d' ' -f1) == "$1" ]]
k(){ kubectl --request-timeout=8s "$@"; }
ns=trg31-hc-a
sys=trg31-hc-u
test "$(k get ns kube-system -o jsonpath={.metadata.uid})" = "$(jq -er .cluster "$doc")"
test "$(k get ns "$ns" -o jsonpath={.metadata.uid})" = "$(jq -er .ns "$doc")"
test "$(k get ns "$sys" -o jsonpath={.metadata.uid})" = "$(jq -er .sys "$doc")"
run=$(jq -er '.journal|select(test("^nv32h-0[1-8]-[12]$"))' "$doc")
test -z "$(k -n "$ns" get deploy target --ignore-not-found -o name)"
test -z "$(k -n "$ns" get artifacttrustassessments assessment --ignore-not-found -o name)"
test -z "$(k -n "$ns" get pods -l trg31.io/target=target -o name)"
test -z "$(k -n "$sys" get pod "$run-control" --ignore-not-found -o name)"
k -n "$sys" get cm "$run" -o json |jq -e --slurpfile d "$doc" '
 .metadata.uid==$d[0].juid and .metadata.resourceVersion==$d[0].jrv and .metadata.deletionTimestamp==null' >/dev/null
for key in trg31-decision trg31-anchor;do
 k -n "$ns" get cm "$key" -o json|jq -e --arg key "$key" --slurpfile d "$doc" '
  .metadata as $m| $d[0].items[]|select(.name==$key)|.uid==$m.uid and .resourceVersion==$m.resourceVersion
    and .labels==$m.labels and $m.deletionTimestamp==null and (($m.ownerReferences//[])|length)==0' >/dev/null
done
for key in trg31-decision trg31-anchor;do
 jq -ce --arg k "$key" '.items[]|select(.name==$k)|{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid,resourceVersion}}' "$doc" |
    k delete --raw="/api/v1/namespaces/$ns/configmaps/$key" -f - >/dev/null
done
echo "aborted channels retired"
