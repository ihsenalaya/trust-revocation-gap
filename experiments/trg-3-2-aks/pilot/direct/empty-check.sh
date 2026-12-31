#!/bin/bash
# This creates one time-limited Pod. All host mounts are read-only and Directory, never DirectoryOrCreate.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
k(){ kubectl --request-timeout=24s "$@"; }
sys(){ k -n trg31-system "$@"; }
pro(){ k -n trg31-protected "$@"; }
hash=$(sha256sum SHA256SUMS)
hash=${hash%% *}
[[ $hash == "$COPY_A_SHA256" && $hash == "$COPY_B_SHA256" && $hash =~ ^[0-9a-f]{64}$ ]]
sha256sum --quiet -c SHA256SUMS
[[ $REGISTRY =~ ^[a-z0-9]{5,50}\.azurecr\.io$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
img=$REGISTRY/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824
cfg=settings.json;inv=inventory.json
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
jq -e --arg run "$run" '.run==$run and .stage=="captured" and .purpose=="partial-failure-only"' failure.json >/dev/null
ns=$(jq -er '.namespace_uid' "$inv")
boot=$(jq -er '.boots[0]' "$inv")
uid=$(jq -ser --arg r "$run" '
 select(length==2 and (map(.name)|sort)==[$r+"-agent",$r+"-retire"] and
 (map(.uid)|unique|length)==2 and (map(.target_uid)|unique|length)==1)|.[0].target_uid' agent-created.jsonl)
[[ $uid =~ ^[0-9a-f-]{36}$ && $ns =~ ^[0-9a-f-]{36}$ && $boot =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg node "$node" --slurpfile c "$cfg" --slurpfile a agent-created.jsonl '
 [.[] | select(.kind=="Pod" and .name==$r+"-agent" and .phase=="Failed" and .node==$node and
  .app[0].image==$c[0].images.agent and .statuses[0].state.terminated.exitCode==1 and
  .statuses[0].restartCount==0 and .labels["trg32.io/pilot"]==$r) | .uid] ==
 [$a[]|select(.name==$r+"-agent")|.uid]' trg31-system.json >/dev/null
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for space in system protected controls;do
   case $space in protected) key=namespace;;*) key=$space;;esac
   k get namespace "trg31-$space" -o json|jq -e --arg r "$run" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i "$inv" '
   .metadata.uid==$i[0].node_uids[0] and .status.nodeInfo.bootID==$i[0].boots[0] and
   .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[0] and .metadata.deletionTimestamp==null' >/dev/null
 sys get cm "$run" -o json|jq -e --slurpfile i "$inv" '.metadata.uid==$i[0].journal_uid' >/dev/null
 pro get deployment target -o json|jq -e --slurpfile i "$inv" '
  .metadata.uid==$i[0].workload_uid and .spec.replicas==0 and (.status.replicas//0)==0 and .metadata.deletionTimestamp==null' >/dev/null
 pro get pods -o json|jq -e '(.items|length)==0' >/dev/null
 sys get pods -o json|jq -e --arg r "$run" '
  all(.items[]; .metadata.name!=$r+"-agent" and
   (if (.spec.serviceAccountName=="agent" or .metadata.labels["app.kubernetes.io/name"]=="controller") then false else true end))' >/dev/null
}
scope
name="$run-audit"
spec=$(jq -nc --arg name "$name" --arg run "$run" --arg ns "$ns" --arg node "$node" --arg boot "$boot" --arg image "$img" --rawfile code empty_check.py '
 {apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:"trg31-system",labels:{"trg32.io/pilot":$run}},spec:{
 restartPolicy:"Never",activeDeadlineSeconds:90,automountServiceAccountToken:false,enableServiceLinks:false,
 nodeSelector:{"kubernetes.io/hostname":$node},securityContext:{seccompProfile:{type:"RuntimeDefault"}},
 containers:[{name:"audit",image:$image,imagePullPolicy:"IfNotPresent",command:["python3","-I","-B","-c",$code],
 env:[{name:"EXPECTED_BOOT",value:$boot}],securityContext:{runAsUser:0,runAsNonRoot:false,readOnlyRootFilesystem:true,
 allowPrivilegeEscalation:false,capabilities:{drop:["ALL"]}},resources:{limits:{cpu:"100m",memory:"64Mi"},requests:{cpu:"10m",memory:"16Mi"}},
 volumeMounts:[["gates","pins","state"][]|{name:.,mountPath:("/"+.),readOnly:true}]}],
 volumes:[{name:"gates",hostPath:{path:("/run/"+$run),type:"Directory"}},
 {name:"pins",hostPath:{path:("/sys/fs/bpf/"+$run),type:"Directory"}},
 {name:"state",hostPath:{path:("/var/lib/trg32/"+$ns),type:"Directory"}}]}}')
puid=$(sys create -f - -o json <<<"$spec"|jq -er '.metadata.uid')
[[ $puid =~ ^[0-9a-f-]{36}$ ]]
for _ in {1..35};do
 live=$(sys get pod "$name" -o json)
 phase=$(jq -er --arg uid "$puid" 'select(.metadata.uid==$uid and .metadata.deletionTimestamp==null)|.status.phase' <<<"$live")
 if [[ $phase == Succeeded || $phase == Failed ]];then break;fi
 sleep 2
done
[[ $phase == Succeeded ]]
jq -e --arg uid "$puid" --arg image "$img" --arg node "$node" --argjson expect "$spec" '
 .metadata.uid==$uid and .spec.nodeName==$node and .spec.automountServiceAccountToken==false and
 ((.spec.initContainers//[])|length)==0 and ((.spec.ephemeralContainers//[])|length)==0 and (.spec.containers|length)==1 and
 .spec.volumes==$expect.spec.volumes and .spec.containers[0].volumeMounts==$expect.spec.containers[0].volumeMounts and
 .spec.containers[0].securityContext==$expect.spec.containers[0].securityContext and .spec.containers[0].command==$expect.spec.containers[0].command and
 .spec.containers[0].image==$image and .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($image|split("@")|last)' <<<"$live" >/dev/null
result=$(sys logs "$name" -c audit |jq -cse 'select(length==1)|.[0]|select(.version=="trg32-readonly-v1")')
scope
[[ $(sys get pod "$name" -o jsonpath='{.metadata.uid}') == "$puid" ]]
src=$(sha256sum empty_check.py)
jq -nc --arg run "$run" --arg uid "$uid" --arg audit "$puid" --arg boot "$boot" --arg image "$img" --arg hash "$hash" --arg source "${src%% *}" --argjson probe "$result" '
 {run:$run,pod:$uid,audit_uid:$audit,boot:$boot,image:$image,archives_sha256:$hash,probe_sha256:$source,probe:$probe,
 purpose:"read-only-check-after-early-failure",retirement:"not-certified"}'

