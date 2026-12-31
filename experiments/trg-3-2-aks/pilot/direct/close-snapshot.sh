#!/bin/bash
# Read-only inventory for an archived C04 collection. No Secret or log access.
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
[[ $run == trg32-pilot-c-02 && $COPY_A_SHA256 =~ ^[0-9a-f]{64}$ && $COPY_A_SHA256 == "$COPY_B_SHA256" ]]
for x in status.json guard.json agent-created.jsonl driver.json transport.json retry.json;do
 [[ -s $x && ! -L $x ]]
 cp "$x" "$work/"
done
jq -e --arg h "$COPY_A_SHA256" --arg r "$run" '
 .scope=="private-capture-transport-only" and .capture_sha256==$h and .run==$r and (.fragments|length)>0' transport.json >/dev/null
jq -e --arg r "$run" --slurpfile c settings.json '
 .scope==$r and .attempt=="trg32-pilot-c-04" and .retry_of=="trg32-pilot-c-03" and .agent==$c[0].images.agent' retry.json >/dev/null
jq -e --arg r "$run" '.run==$r and .stage=="activated" and .exit==0' status.json >/dev/null
jq -e --arg r "$run" '.run==$r and .stage=="issued" and .exit==0' driver.json >/dev/null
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
scope
jq -se --slurpfile a "$work/trg31-system.json" --slurpfile p "$work/trg31-protected.json" --arg r "$run" '
 length==2 and .[0].target_uid==.[1].target_uid and
 .[0].name==$r+"-agent" and .[1].name==$r+"-retire" and
 (.[0].target_uid as $target | any($p[0][];.kind=="Pod" and .uid==$target)) and
 all(.[]; . as $row|any($a[0][];.kind=="Pod" and .uid==$row.uid and .name==$row.name and .labels["trg32.io/pilot"]==$r))' agent-created.jsonl >/dev/null
jq -e --slurpfile g guard.json '
 .metadata.uid==$g[0].uid and .metadata.resourceVersion==$g[0].rv and .metadata.deletionTimestamp==null' "$work/validatingwebhookconfigurations.admissionregistration.k8s.io.json" >/dev/null
jq -nc --arg run "$run" --arg h "$COPY_A_SHA256" '{run:$run,stage:"captured",purpose:"withdraw-after-capture",archives_sha256:$h}' > "$work/closure.json"
(cd "$work";sha256sum ./* > SHA256SUMS)
bytes=$(tar cf - -C "$work" .|base64 -w0)
((${#bytes}<460000)) || { echo "snapshot too large" >&2;exit 3; }
printf '%s\n' "$bytes"
