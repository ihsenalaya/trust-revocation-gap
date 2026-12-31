#!/bin/bash
# Optional, inside an already authenticated private API session.
# Only the pinned cluster namespace and two exact Node names are read.
set -euo pipefail
set +x
umask 077
for id in "$KUBE_SYSTEM_UID" "$NODE0_UID" "$NODE1_UID" "$BOOT0_ID" "$BOOT1_ID";do
  [[ $id =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]
done
[[ $NODE0 =~ ^aks-[0-9a-z-]+$ && $NODE1 =~ ^aks-[0-9a-z-]+$ ]]
[[ $NODE0 != "$NODE1" && $NODE0_UID != "$NODE1_UID" && $BOOT0_ID != "$BOOT1_ID" ]]
get(){ kubectl --request-timeout=8s get --raw="$1" 2>/dev/null; }
cluster(){
  get /api/v1/namespaces/kube-system | jq -e --arg uid "$KUBE_SYSTEM_UID" '
    .kind=="Namespace" and .metadata.uid==$uid and .metadata.deletionTimestamp==null' >/dev/null
}
one(){
  get "/api/v1/nodes/$1" | jq -ce --arg uid "$2" --arg boot "$3" --arg name "$1" '
    select(.kind=="Node" and .metadata.name==$name and .metadata.uid==$uid and .metadata.deletionTimestamp==null and
           .status.nodeInfo.bootID==$boot and .metadata.labels["kubernetes.io/hostname"]==$name) |
    {linux:(.status.nodeInfo.operatingSystem=="linux" and .metadata.labels["kubernetes.io/os"]=="linux"),
     amd64:(.status.nodeInfo.architecture=="amd64" and .metadata.labels["kubernetes.io/arch"]=="amd64"),
     ready:(any(.status.conditions[];.type=="Ready" and .status=="True") and .spec.unschedulable!=true),
     selector:(.metadata.labels["trg31.io/disposable"]=="true")}'
}
cluster
a=$(one "$NODE0" "$NODE0_UID" "$BOOT0_ID")
b=$(one "$NODE1" "$NODE1_UID" "$BOOT1_ID")
a2=$(one "$NODE0" "$NODE0_UID" "$BOOT0_ID")
b2=$(one "$NODE1" "$NODE1_UID" "$BOOT1_ID")
[[ $a == "$a2" && $b == "$b2" ]]
cluster
jq -nc --argjson a "$a" --argjson b "$b" '
  {schema:"trg.bg.nodes/1",scope_checked:true,unchanged:true,utc:(now|todateiso8601),workers:[$a,$b]}'
