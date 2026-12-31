#!/bin/bash
# UID capture. Execute only through the dedicated laboratory context.
set -euo pipefail
shopt -s inherit_errexit
umask 077
cfg=$1
run=$(jq -er .run "$cfg")
[[ $run =~ ^trg32-pilot-[bc]-[0-9][0-9]$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
a=$(jq -er '.nodes[0]' "$cfg")
b=$(jq -er '.nodes[1]' "$cfg")
[[ $a != "$b" && $a =~ ^aks-[a-z0-9-]+$ && $b =~ ^aks-[a-z0-9-]+$ ]]
k(){ kubectl --request-timeout=8s "$@"; }
nsid(){
 k get namespace "$1" -o json | jq -er --arg name "$1" --arg run "$run" '
 select(.metadata.name==$name and .metadata.deletionTimestamp==null and .status.phase=="Active" and
   .metadata.labels["trg32.io/pilot"]==$run and .metadata.labels["trg31.io/experiment"]=="dedicated")|.metadata.uid'
}
node(){
 k get node "$1" -o json | jq -ce --arg n "$1" '
 select(.metadata.name==$n and .metadata.labels["kubernetes.io/hostname"]==$n and
   .metadata.deletionTimestamp==null and .spec.unschedulable!=true and .status.nodeInfo.operatingSystem=="linux" and
   .status.nodeInfo.architecture=="amd64" and (.status.nodeInfo.containerRuntimeVersion|startswith("containerd://")) and
   any(.status.conditions[];.type=="Ready" and .status=="True") and
   all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False"))|
 {uid:.metadata.uid,boot:.status.nodeInfo.bootID}'
}
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
sys=$(nsid trg31-system)
pro=$(nsid trg31-protected)
ctrl=$(nsid trg31-controls)
one=$(node "$a")
two=$(node "$b")
journal=$(k -n trg31-system get configmap "$run" -o json | jq -er --arg r "$run" '
 select(.metadata.labels["trg32.io/pilot"]==$r and .data=={bootstrap:"trg32/v1"} and
 .immutable!=true and .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0 and
 (.binaryData//{}|length)==0)|.metadata.uid')
deployment=$(k -n trg31-protected get deployment target -o json | jq -er --arg r "$run" --slurpfile c "$cfg" '
 select(.metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and .spec.replicas==0 and
 (.status.replicas//0)==0 and .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$c[0].nodes[0] and
 .spec.template.spec.containers[0].image==$c[0].images.probe and
 (.spec.template.spec.containers|length)==1 and .spec.template.spec.automountServiceAccountToken==false and
 .spec.template.metadata.labels["trg31.io/target"]=="target")|.metadata.uid')
ata=$(k -n trg31-protected get artifacttrustassessments.trust.trustgap.io assessment -o json | jq -er --arg r "$run" --slurpfile c "$cfg" '
 select(.metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and
 .spec.workload=={kind:"Deployment",namespace:"trg31-protected",name:"target"} and
 .spec.artifactRef==$c[0].images.probe and .spec.enforcementPolicy.onRevoked==$c[0].action and
 (.status.observedGeneration//0)==0)|.metadata.uid')
k -n trg31-protected get pods -o json | jq -e '(.items|length)==0' >/dev/null
jq -nc --arg run "$run" --arg cl "$KUBE_SYSTEM_UID" --arg sys "$sys" --arg target "$pro" --arg ctrl "$ctrl" \
 --arg j "$journal" --arg ata "$ata" --arg dep "$deployment" --arg a "$a" --arg b "$b" --argjson u "$one" --argjson v "$two" '
 {run:$run,cluster_uid:$cl,system_uid:$sys,namespace_uid:$target,controls_uid:$ctrl,journal_uid:$j,
  assessment_uid:$ata,workload_uid:$dep,nodes:[$a,$b],node_uids:[$u.uid,$v.uid],boots:[$u.boot,$v.boot]}'
