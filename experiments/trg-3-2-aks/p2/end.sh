#!/bin/bash
# Called with the extracted, byte-identical archive after dual readback.
set -euo pipefail
k(){ kubectl --request-timeout=12s "$@"; }
run=trg32-p2-02
cd "$run"
sum=$(sha256sum SHA256SUMS)
[[ ${sum%% *} == "$COPY_A_SHA256" && $COPY_B_SHA256 == "$COPY_A_SHA256" ]]
sha256sum --quiet -c SHA256SUMS
jq -e '.stage=="collected" and .exit==0' status.json >/dev/null
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
[[ $(k -n trg31-hc-a get networkpolicy "$run-deny" --ignore-not-found -o name) == "" ]]
for role in client target witness;do
 ns=trg31-hc-a
 if [[ $role == client ]];then ns=trg31-hc-u;fi
 name="$run-$role"
 live=$(k -n "$ns" get pod "$name" --ignore-not-found -o json)
 if [[ -z "$live" ]];then continue;fi
 jq -ce --arg r "$run" --arg s "$ns" --slurpfile ref "$role.final.json" '
 select(.metadata.uid==$ref[0].uid and .metadata.namespace==$s and .metadata.labels["trg32.io/http-run"]==$r and
 .metadata.labels==$ref[0].labels and .metadata.name==$ref[0].name and (.metadata.ownerReferences//[]|length)==0 and
 .status.phase=="Succeeded" and .metadata.deletionTimestamp==null)|
 {apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:.metadata.uid,resourceVersion:.metadata.resourceVersion}}' <<<"$live" |
 k delete --raw="/api/v1/namespaces/$ns/pods/$name" -f - >/dev/null
 k -n "$ns" wait --for=delete "pod/$name" --timeout=12s >/dev/null
 echo "retired $role"
done
