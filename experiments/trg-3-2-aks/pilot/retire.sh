#!/bin/bash
# Called only AFTER external re-read of both archives and controlled target/agent withdrawal.
# This never deletes Kubernetes objects. The pinned program itself validates detachment.
set -euo pipefail
shopt -s inherit_errexit
umask 077
cfg=$1;inv=$2;receipt=$3
[[ $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ && $COPY_A_SHA256 =~ ^[0-9a-f]{64}$ && $COPY_A_SHA256 == "$COPY_B_SHA256" ]]
run=$(jq -er 'select(.backend=="C")|.run' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
node=$(jq -er '.nodes[0]' "$inv")
ns=$(jq -er '.namespace_uid' "$inv")
uid=$(jq -ser --arg r "$run" '
 select(length==2 and (map(.name)|sort)==[$r+"-agent",$r+"-retire"] and
 (map(.uid)|unique|length)==2 and (map(.target_uid)|unique|length)==1)|.[0].target_uid' "$receipt")
retire=$(jq -ser --arg n "$run-retire" '.[]|select(.name==$n)|.uid' "$receipt")
[[ $node =~ ^aks-[a-z0-9-]+$ && $ns =~ ^[0-9a-f-]{36}$ && $uid =~ ^[0-9a-f-]{36}$ && $retire =~ ^[0-9a-f-]{36}$ ]]
k(){ kubectl --request-timeout=8s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
[[ $(k get namespace trg31-protected -o jsonpath='{.metadata.uid}') == "$ns" ]]
[[ $(k get namespace trg31-system -o jsonpath='{.metadata.uid}') == "$(jq -er .system_uid "$inv")" ]]
k get node "$node" -o json |jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].node_uids[0] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[0] and
 .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null' >/dev/null
sys get configmap "$run" -o json |jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].journal_uid and .metadata.deletionTimestamp==null' >/dev/null
pro get deployment target -o json |jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].workload_uid and .spec.replicas==0 and (.status.replicas//0)==0 and .metadata.deletionTimestamp==null' >/dev/null
pro get pods -o json |jq -e '(.items|length)==0' >/dev/null
agent=$(sys get pod "$run-agent" -o name --ignore-not-found)
[[ -z $agent ]]
live(){
 sys get pod "$run-retire" -o json |jq -e --arg expected "$retire" --arg pod "$uid" --arg run "$run" --arg node "$node" --slurpfile c "$cfg" '
 .metadata.uid==$expected and .metadata.deletionTimestamp==null and .metadata.labels["trg32.io/pilot"]==$run and
 .spec.nodeName==$node and .spec.serviceAccountName=="retire" and (.spec.containers|length)==1 and
 .spec.containers[0].image==$c[0].images.agent and .spec.containers[0].args==["hold"] and
 ([.spec.containers[0].env[]|select(.name=="TRG32_TARGET_POD_UID").value]==[$pod]) and
 (.status.containerStatuses|length)==1 and .status.containerStatuses[0].state.running!=null and
 .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].images.agent|split("@")|last)' >/dev/null
}
live
sys exec "$run-retire" -c retire -- /trg-agent retire "$uid" "$ns"
live
jq -nc --arg run "$run" --arg pod "$uid" --arg digest "$COPY_A_SHA256" '{run:$run,pod:$pod,archives_sha256:$digest,retire_exit:0}'
