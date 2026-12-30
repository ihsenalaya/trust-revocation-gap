#!/bin/bash
# UID and resourceVersion preconditions. Only finished calibration Pods
# associated with the exact archived manifest. No cluster-wide changes.
set -euo pipefail
umask 077
run=$1
[[ $run =~ ^trg32-tcp-[au]-[0-9][0-9]$ && -d $run && ! -L $run ]]
: "$KUBE_SYSTEM_UID" "$NS_UID" "$NODE_UID" "$BOOT_ID" "$IMAGE_DIGEST" "$COPY_A_SHA256" "$COPY_B_SHA256"
sha=$(sha256sum "$run/SHA256SUMS" | cut -d' ' -f1)
[[ $sha == "$COPY_A_SHA256" && $sha == "$COPY_B_SHA256" ]]
(cd "$run" && sha256sum --quiet -c SHA256SUMS)
ns=$(jq -er --arg run "$run" --arg cl "$KUBE_SYSTEM_UID" --arg nu "$NS_UID" --arg nd "$NODE_UID" --arg boot "$BOOT_ID" --arg pin "$IMAGE_DIGEST" \
 'select(.run==$run and .cluster==$cl and .ns_uid==$nu and .node_uid==$nd and .boot==$boot and .image==$pin)|.ns' "$run/identity.json")
[[ $ns == trg31-hc-a || $ns == trg31-hc-u ]]
node=$(jq -er .node "$run/identity.json")
[[ $node =~ ^[a-zA-Z0-9.-]+$ && $IMAGE_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]
[[ $(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
[[ $(kubectl get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$NS_UID" ]]
kubectl get node "$node" -o json | jq -e --arg uid "$NODE_UID" --arg boot "$BOOT_ID" '.metadata.uid==$uid and .status.nodeInfo.bootID==$boot' >/dev/null
for role in client target witness;do
 [[ -f $run/$role.uid ]] || continue
 id=$(<"$run/$role.uid")
 [[ $id =~ ^[0-9a-f-]{36}$ ]]
 name="$run-$role"
 p=$(kubectl -n "$ns" get pod "$name" --ignore-not-found -o json)
 [[ -n $p ]] || continue
 rv=$(jq -er --arg id "$id" --arg ns "$ns" --arg name "$name" --arg node "$node" --arg pin "$IMAGE_DIGEST" --arg run "$run" --arg role "$role" '
  select(.metadata.uid==$id and .metadata.name==$name and .metadata.namespace==$ns and .spec.nodeName==$node and
    .metadata.labels["trg32.io/calibration"]==$run and .metadata.labels["trg32.io/role"]==$role and
    (.metadata.ownerReferences//[]|length)==0 and .metadata.deletionTimestamp==null and
    (.status.phase=="Succeeded" or .status.phase=="Failed") and (.spec.containers|length)==1 and
    .spec.containers[0].name==$role and (.spec.containers[0].image|endswith("/trg/traffic@"+$pin)))
    | .metadata.resourceVersion|select(length>0)' <<<"$p")
 jq -nc --arg uid "$id" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}' |
  kubectl delete --raw="/api/v1/namespaces/$ns/pods/$name" -f - >/dev/null
 for _ in {1..15};do
  current=$(kubectl -n "$ns" get pod "$name" -o name --ignore-not-found)
  [[ -n $current ]] || break
  sleep 1
 done
 [[ -z $current ]]
 printf '%s removed\n' "$role"
done
