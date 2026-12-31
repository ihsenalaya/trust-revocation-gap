#!/bin/bash
# Only from an extracted, twice verified private archive. Never delete by selector.
set -euo pipefail
umask 077
run=$1
[[ $run =~ ^trg32-livegen-[au]-[0-9][0-9]$ && -d $run && ! -L $run ]]
digest=$(sha256sum "$run/SHA256SUMS"|cut -d' ' -f1)
[[ $digest == "$COPY_A_SHA256" && $digest == "$COPY_B_SHA256" ]]
(cd "$run" && sha256sum --quiet -c SHA256SUMS)
cfg=$run/render.json
ns=$(jq -er .ns "$cfg")
sys=$(jq -er .sys "$cfg")
node=$(jq -er .node "$cfg")
img=$(jq -er .image "$cfg")
[[ $ns =~ ^trg31-hc-[au]$ && $sys =~ ^trg31-hc-[au]$ && $sys != "$ns" && $run == "trg32-livegen-${ns: -1}-"* ]]
[[ $node =~ ^aks-[a-z0-9-]+$ && $img =~ ^[a-z0-9]+\.azurecr\.io/trg/d32-livegen@sha256:[0-9a-f]{64}$ ]]
jq -e --arg run "$run" '.run==$run' "$cfg" >/dev/null
k(){ kubectl --request-timeout=8s "$@"; }
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
[[ $(k get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$NS_UID" ]]
[[ $(k get namespace "$sys" -o jsonpath='{.metadata.uid}') == "$JOURNAL_NS_UID" ]]
jq -e --arg c "$KUBE_SYSTEM_UID" --arg s "$JOURNAL_NS_UID" --arg n "$NS_UID" --arg u "$NODE_UID" --arg b "$BOOT_ID" '
 .scope==true and .cluster==$c and .journal_namespace==$s and .namespace==$n and .node==$u and .boot==$b' "$run/status.json" >/dev/null
k get node "$node" -o json|jq -e --arg u "$NODE_UID" --arg b "$BOOT_ID" '.metadata.uid==$u and .status.nodeInfo.bootID==$b' >/dev/null
for role in client target journal;do
 file=$run/$role.created.json
 [[ -e $file ]] || continue
 [[ -s $file && ! -L $file ]]
 space=$ns
 if [[ $role == journal ]];then space=$sys;fi
 name="$run-$role"
 uid=$(jq -er --arg n "$name" --arg ns "$space" 'select(.name==$n and .namespace==$ns)|.uid' "$file")
 [[ $uid =~ ^[0-9a-f-]{36}$ ]]
 current=$(k -n "$space" get pod "$name" --ignore-not-found -o json)
 [[ -n $current ]] || continue
 rv=$(jq -er --arg run "$run" --arg ns "$space" --arg n "$name" --arg node "$node" --arg u "$uid" --arg img "$img" --arg r "$role" '
    select(.metadata.name==$n and .metadata.namespace==$ns and .metadata.uid==$u and
    (.metadata.ownerReferences//[]|length)==0 and .metadata.deletionTimestamp==null and
    .metadata.labels["trg32.io/livegen"]==$run and .spec.nodeName==$node and .spec.serviceAccountName=="workload" and
    .spec.automountServiceAccountToken==false and (.spec.containers|length)==1 and
    .spec.containers[0].name==$r and .spec.containers[0].image==$img and
    (.status.phase=="Succeeded" or .status.phase=="Failed"))|.metadata.resourceVersion|select(length>0)' <<<"$current")
 jq -nc --arg uid "$uid" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",propagationPolicy:"Foreground",preconditions:{uid:$uid,resourceVersion:$rv}}' |
    k delete --raw="/api/v1/namespaces/$space/pods/$name" -f - >/dev/null
 for _ in {1..20};do
   current=$(k -n "$space" get pod "$name" --ignore-not-found -o name)
   [[ -z $current ]] && break
   sleep 1
 done
 [[ -z $current ]]
 echo "retired $role"
done
