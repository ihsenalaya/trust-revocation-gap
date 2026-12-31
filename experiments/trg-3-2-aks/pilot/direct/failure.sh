#!/bin/bash
# Non-mutating inventory FOR AN INTERRUPTED PILOT ONLY. No Secret objects or keys in output.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=settings.json;inv=inventory.json
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
k(){ kubectl --request-timeout=24s "$@"; }
stage=scope
work=$(mktemp -d)
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in system protected controls;do
   case $ns in protected) key=namespace;;*) key=$ns;;esac
   k get namespace "trg31-$ns" -o json|jq -e --arg r "$run" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i "$inv" '
   .metadata.uid==$i[0].node_uids[0] and .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null' >/dev/null
}
scope
cp "$cfg" "$inv" "$work/"
for x in status.json guard.json agent-created.jsonl driver.json;do
 if [[ -s $x && ! -L $x ]];then cp "$x" "$work/";fi
done
stage=capture
for ns in trg31-system trg31-controls trg31-protected;do
 k -n "$ns" get deployments,replicasets,pods,roles,rolebindings,serviceaccounts,services -o json|
 jq -ce --arg run "$run" '
 [.items[]|select(.metadata.labels["trg32.io/pilot"]==$run or .kind=="Pod" or .kind=="ReplicaSet")|
 {kind,name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,ns:.metadata.namespace,
 labels:.metadata.labels,owner:.metadata.ownerReferences,deleted:.metadata.deletionTimestamp,
 replicas:.spec.replicas,ready:.status.readyReplicas,node:.spec.nodeName,phase:.status.phase,
 app:[(.spec.containers//.spec.template.spec.containers//[])[]|{name,image}],
 init:[(.spec.initContainers//.spec.template.spec.initContainers//[])[]|{name,image}],
 statuses:.status.containerStatuses,init_statuses:.status.initContainerStatuses,
 conditions:.status.conditions,roleRef:.roleRef,subjects:.subjects,rules:.rules}]' > "$work/$ns.json"
 k -n "$ns" get events -o json|jq -c '[.items[]|{uid:.involvedObject.uid,object:.involvedObject.name,reason,message,
 count,stamp:(.eventTime//.lastTimestamp//.metadata.creationTimestamp)}]|sort_by(.stamp)|.[-25:]' > "$work/$ns.events"
done
k -n trg31-protected get artifacttrustassessments.trust.trustgap.io assessment -o json|
 jq -ce --slurpfile i "$inv" 'select(.metadata.uid==$i[0].assessment_uid)|del(.metadata.managedFields)' > "$work/assessment.json"
k -n trg31-system get cm "$run" -o json|
 jq -ce --slurpfile i "$inv" 'select(.metadata.uid==$i[0].journal_uid)|del(.metadata.managedFields)' > "$work/journal.json"
for resource in validatingwebhookconfigurations.admissionregistration.k8s.io clusterrolebindings.rbac.authorization.k8s.io clusterroles.rbac.authorization.k8s.io;do
 name=$run
 if [[ $resource == validatingwebhook* ]];then name=trg31-guard;fi
 k get "$resource" "$name" --ignore-not-found -o json|jq -c --arg r "$run" '
 select(.metadata.labels["trg32.io/pilot"]==$r)|del(.metadata.managedFields)' > "$work/$resource.json"
done
for role in source webhook controller agent retire;do
 if [[ $role == agent || $role == retire ]];then
  p=$(jq -r --arg name "$run-$role" '.[]|select(.kind=="Pod" and .name==$name)|.name' "$work/trg31-system.json")
 else
  p=$(jq -r --arg n "$role" '.[]|select(.kind=="Pod" and .labels["app.kubernetes.io/name"]==$n)|.name' "$work/trg31-system.json")
 fi
 if [[ -z $p || ! $p =~ ^[a-z0-9-]+$ ]];then continue;fi
 if ! k -n trg31-system logs "$p" -c "$role" --tail=20 --limit-bytes=16000 > "$work/$role.log" 2>&1;then
  printf '%s\n' "$role" >> "$work/missing.log"
 fi
done
scope
stage=captured
jq -nc --arg run "$run" --arg stage "$stage" '{run:$run,stage:$stage,purpose:"partial-failure-only"}' > "$work/failure.json"
(cd "$work";sha256sum ./* > SHA256SUMS)
bytes=$(tar cf - -C "$work" .|base64 -w0)
((${#bytes}<460000)) || { echo "partial diagnostics too large" >&2;exit 3; }
printf '%s\n' "$bytes"
