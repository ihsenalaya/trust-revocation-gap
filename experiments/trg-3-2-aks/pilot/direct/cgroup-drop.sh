#!/bin/bash
# UID-preconditioned removal of the single, completed, read-only cgroup check.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
k(){ kubectl --request-timeout=16s "$@"; }
sys(){ k -n trg31-system "$@"; }
h=$(sha256sum cg.json)
h=${h%% *}
[[ $h == "$CG_A_SHA256" && $h == "$CG_B_SHA256" && $h =~ ^[0-9a-f]{64}$ ]]
run=trg32-pilot-c-02
name=$run-cgcheck
[[ $REGISTRY =~ ^[a-z0-9]{5,50}\.azurecr\.io$ ]]
img=$REGISTRY/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
jq -e --arg k "$KUBE_SYSTEM_UID" --arg run "$run" '.cluster_uid==$k and .run==$run' inventory.json >/dev/null
node=$(jq -er '.nodes[0]' inventory.json)
[[ $node =~ ^aks-[a-z0-9-]+$ ]]
k get namespace trg31-system -o json|jq -e --slurpfile i inventory.json --arg r "$run" '
 .metadata.uid==$i[0].system_uid and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null' >/dev/null
k get node "$node" -o json|jq -e --slurpfile i inventory.json '
 .metadata.uid==$i[0].node_uids[0] and .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null' >/dev/null
id=$(jq -er --arg r "$run" --arg img "$img" --slurpfile a agent-created.jsonl --slurpfile i inventory.json '
 select(.run==$r and .purpose=="read-only-cgroup-diagnostic" and .qualifies==false and .image==$img and
 .boot==$i[0].boots[0] and .probe.version=="cg-readonly-v1" and .probe.boot_ok==true and
 .pod==$a[0].target_uid and .pod==$a[1].target_uid and .probe.ro==true and .probe.fs=="cgroup2")|.audit_uid' cg.json)
[[ $id =~ ^[0-9a-f-]{36}$ ]]
live=$(sys get pod "$name" -o json)
rv=$(jq -er --arg uid "$id" --arg r "$run" --arg img "$img" --arg node "$node" --slurpfile g cg.json '
 select(.metadata.uid==$uid and .metadata.deletionTimestamp==null and .metadata.labels["trg32.io/pilot"]==$r and
 (.metadata.ownerReferences//[]|length)==0 and .spec.nodeName==$node and .status.phase=="Succeeded" and
 .spec.restartPolicy=="Never" and .spec.automountServiceAccountToken==false and (.spec.containers|length)==1 and
 .spec.containers[0].name=="cgcheck" and .spec.containers[0].image==$img and .status.containerStatuses[0].restartCount==0 and
 .spec.containers[0].volumeMounts==[{name:"cg",mountPath:"/host/cgroup",readOnly:true}] and
 [.spec.containers[0].env[]|select(.name=="CID")|.value]==[$g[0].bound.cid] and (.spec.volumes|length)==1 and
 .spec.volumes[0].hostPath.type=="Directory" and (.spec.volumes[0].hostPath.path|endswith("-pod"+($g[0].pod|gsub("-";"_"))+".slice")))|
 .metadata.resourceVersion' <<<"$live")
sys logs "$name" -c cgcheck |jq -se --slurpfile g cg.json '.==[$g[0].probe]' >/dev/null
jq -nc --arg uid "$id" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}' |
k delete --raw="/api/v1/namespaces/trg31-system/pods/$name" -f - >/dev/null
gone=$(sys get pod "$name" --ignore-not-found -o name)
[[ -z $gone ]]
echo 'verified withdrawal of cgroup diagnostic only'

