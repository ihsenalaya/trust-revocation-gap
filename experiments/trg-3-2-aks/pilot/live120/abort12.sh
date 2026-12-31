#!/bin/bash
# Single on-node 3.2 quarantine pilot. Requires the successful receipt from start.sh.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=settings.json;inv=inventory.json
for f in settings.json inventory.json agent-created.jsonl status.json source.json target.json guard.json prefix.json retry.json hold-trg31-controls.json hold-trg31-protected.json hold-trg31-system.json;do [[ -s $f && ! -L $f ]];done
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
jq -e --arg run "$run" '.run==$run and .exit==0 and .stage=="activated"' status.json >/dev/null
k(){ kubectl --request-timeout=8s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in system protected controls;do
   case $ns in protected) key=namespace;;*) key=$ns;;esac
   k get namespace "trg31-$ns" -o json|jq -e --arg r "trg32-pilot-c-02" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and
   ($key!="namespace" or (.metadata.labels|.["kubernetes.io/metadata.name"]=="trg31-protected" and
    .["kubernetes.azure.com/managedby"]!="aks" and .["control-plane"]!="true")) and
   .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i "$inv" '
   .metadata.uid==$i[0].node_uids[0] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[0] and
   .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null and
   any(.status.conditions[];.type=="Ready" and .status=="True") and all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
 k get validatingwebhookconfiguration trg31-guard -o json|jq -e --slurpfile g guard.json --slurpfile c "$cfg" '
 .metadata.uid==$g[0].uid and .metadata.resourceVersion==$g[0].rv and .metadata.deletionTimestamp==null and
 .metadata.labels["trg32.io/pilot"]==$c[0].run and (.webhooks|length)==1 and
 (.webhooks[0]|.name=="guard.trg31.io" and .failurePolicy=="Fail" and .clientConfig.caBundle==$c[0].webhook_ca and
 .namespaceSelector==$g[0].selector and .namespaceSelector.matchLabels=={"kubernetes.io/metadata.name":"trg31-protected"} and
 .matchConditions==null and (.objectSelector==null or .objectSelector=={}))' >/dev/null
}
scope
source=$(jq -er .name source.json)
check_source(){
 sys get pod "$source" -o json|jq -e --slurpfile s source.json --slurpfile c "$cfg" '
 .metadata.uid==$s[0].uid and .metadata.deletionTimestamp==null and .spec.nodeName==$c[0].nodes[0] and
 .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].images.source|split("@")|last)' >/dev/null
}
check_source

[[ "$run" == "trg32-pilot-c-09" ]]
jq -e --arg r "$run" --slurpfile i "$inv" ' .scope==$r and .attempt=="trg32-pilot-c-12" and .journal_uid==$i[0].journal_uid and .revision=="live120" and .prior_generation==65' retry.json >/dev/null
for ns in trg31-system trg31-controls trg31-protected;do
 k -n "$ns" get cm trg31-probes-b -o json|jq -e --slurpfile h "hold-$ns.json" --arg run "$run" '
   .metadata.uid==$h[0].uid and .metadata.resourceVersion==$h[0].rv and .data=={"plan.json":"{}"} and
   .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null' >/dev/null
done
pt=$(jq -er .uid target.json)
pro get pod "$(jq -er .name target.json)" -o json|jq -e --arg p "$pt" --arg n "$node" '
  .metadata.uid==$p and .spec.nodeName==$n and .metadata.labels["trg31.io/target"]=="target-b" and .metadata.deletionTimestamp==null' >/dev/null
sys get cm "$run" -o json |jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].journal_uid and (.data.record|fromjson|.Binding.WorkloadUID==$i[0].workload_uid and
 .Binding.AssessmentUID==$i[0].assessment_uid and .Generation>65 and .State=="TRUSTED")' >/dev/null
check_source
sys exec "$source" -c source -- /admission32 issue revoked >&2
for i in {1..25};do
 if pro get cm trg31-decision-b -o json | jq -e --slurpfile i "$inv" '
   .data.workloadUID==$i[0].workload_uid and .data.assessmentUID==$i[0].assessment_uid and
   .data.state=="REVOKED" and .data.operational=="applied"' >/dev/null;then
  sys get cm "$run" -o json |jq -ce --slurpfile i "$inv" '
   select(.metadata.uid==$i[0].journal_uid and (.data.record|fromjson|.State=="REVOKED"))|
   {withdrawn:true,generation:(.data.record|fromjson|.Generation)}'
  exit 0
 fi
 sleep 1
done
exit 3
