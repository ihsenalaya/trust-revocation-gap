#!/bin/bash
# Non-mutating read of the quiescent C02 prefix. No access to Secrets.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=settings.json; inv=inventory.json
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run == trg32-pilot-c-02 && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
k(){ kubectl --request-timeout=24s "$@"; }
sys(){ k -n trg31-system "$@"; }
pro(){ k -n trg31-protected "$@"; }
tmp=$(mktemp -d)
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in system protected controls;do
   case $ns in protected) key=namespace;;*) key=$ns;;esac
   k get namespace "trg31-$ns" -o json|jq -e --arg r "$run" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and
   .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i "$inv" '
   .metadata.uid==$i[0].node_uids[0] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[0] and
   .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null and
   any(.status.conditions[];.type=="Ready" and .status=="True") and all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
}
scope
echo 'prefix: vacancy' >&2
for ns in trg31-system trg31-protected trg31-controls;do
 k -n "$ns" get pods -o json|jq -e '(.items|length)==0' >/dev/null
 k -n "$ns" get cm trg31-probes -o json|jq -e --arg run "$run" '
 .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and .data=={"plan.json":"{}"}' >/dev/null
done
prior=$(k get validatingwebhookconfiguration trg31-guard --ignore-not-found -o name)
[[ -z $prior ]]
echo 'prefix: decision and owner bindings' >&2
journal(){
 sys get configmap "$run" -o json |jq -ce --slurpfile i "$inv" --arg run "$run" '
 select(.metadata.uid==$i[0].journal_uid and .metadata.labels["trg32.io/pilot"]==$run and
 .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0 and
 (.data|keys)==["record","signature"] and (.data.signature|length)==88 and
 (.data.record|fromjson|.State=="TRUSTED" and .Generation>0 and .Binding.AssessmentUID==$i[0].assessment_uid and
 .Binding.WorkloadUID==$i[0].workload_uid and .Binding.Backend=="C"))|
 {uid:.metadata.uid,rv:.metadata.resourceVersion,data}'
}
journal > "$tmp/journal"
pro get cm trg31-anchor trg31-decision -o json |jq -ce '
 select((.items|length)==2 and all(.items[];.metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0))|
 [.items[]|{name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name)' > "$tmp/local"
pro get artifacttrustassessments.trust.trustgap.io assessment -o json |jq -ce --slurpfile i "$inv" '
 select(.metadata.uid==$i[0].assessment_uid and .metadata.deletionTimestamp==null)|
 {uid:.metadata.uid,rv:.metadata.resourceVersion,generation:.metadata.generation,status}' > "$tmp/ata"
echo 'prefix: existing deployments' >&2
for ns in trg31-system trg31-protected;do
 k -n "$ns" get deployments -o json|jq -ce --arg run "$run" --slurpfile c "$cfg" --slurpfile i "$inv" --arg ns "$ns" '
 select(([.items[].metadata.name]|sort)==(if $ns=="trg31-system" then ["controller","source","webhook"] else ["target"] end) and
 all(.items[]; .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .spec.replicas==0 and (.status.replicas//0)==0 and
 (.spec.template.spec.containers|length)==1 and
 (.metadata.name as $name|.spec.template.spec.containers[0].image==$c[0].images[if $name=="target" then "probe" else $name end]) and
 (.metadata.name!="target" or .metadata.uid==$i[0].workload_uid)))|
 [.items[]|{name:.metadata.name,uid:.metadata.uid,generation:.metadata.generation,rv:.metadata.resourceVersion}]|sort_by(.name)' > "$tmp/$ns"
done
scope
a=$(journal)
[[ $a == "$(<"$tmp/journal")" ]]
jq -nc --arg run "$run" --slurpfile i "$inv" --slurpfile j "$tmp/journal" --slurpfile loc "$tmp/local" --slurpfile ata "$tmp/ata" --slurpfile s "$tmp/trg31-system" --slurpfile p "$tmp/trg31-protected" '
 {run:$run,kind:"prefix-32-quiesced-v1",inventory:$i[0],journal:$j[0],local:$loc[0],ata:$ata[0],deployments:($s[0]+$p[0])}'
