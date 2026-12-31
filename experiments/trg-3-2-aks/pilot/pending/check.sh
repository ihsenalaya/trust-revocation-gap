#!/bin/bash
# Non-mutating read of the previous C05/C06 boundary. No access to Secrets.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=settings.json; inv=inventory.json; old=basis.json
run=trg32-pilot-c-02
[[ $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" --slurpfile b "$old" '
 .run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes and .journal_uid==$b[0].journal.uid and
 (.nodes|length)==2 and (.nodes|unique|length)==2 and $c[0].backend=="C" and
 $c[0].action=="quarantine" and $c[0].placement=="intra" and $c[0].run==$r' "$inv" >/dev/null
k(){ kubectl --request-timeout=16s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
tmp=$(mktemp -d)
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in system protected controls;do
   case $ns in protected) key=namespace;;*) key=$ns;;esac
   k get namespace "trg31-$ns" -o json |jq -e --arg r "$run" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and
   .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
 done
 for index in 0 1;do
   node=$(jq -er --argjson j "$index" '.nodes[$j]' "$inv")
   [[ $node =~ ^aks-[a-z0-9-]+$ ]]
   k get node "$node" -o json |jq -e --slurpfile i "$inv" --argjson j "$index" '
   .metadata.uid==$i[0].node_uids[$j] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[$j] and
   .status.nodeInfo.bootID==$i[0].boots[$j] and .metadata.deletionTimestamp==null and
   any(.status.conditions[];.type=="Ready" and .status=="True") and all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
 done
}
journal(){
 sys get configmap "$run" -o json |jq -ce --arg run "$run" --slurpfile b "$old" '
 select(.metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .immutable!=true and (.binaryData//{})=={} and
 (.data.record|fromjson|.State=="REVOKED"))|
 {uid:.metadata.uid,rv:.metadata.resourceVersion,data}|select(.==$b[0].journal)'
}
scope
journal > "$tmp/journal"
for kind in validatingwebhookconfiguration clusterrole clusterrolebinding; do
 name=$run
 if [[ $kind == validatingwebhookconfiguration ]]; then name=trg31-guard;fi
 absent=$(k get "$kind" "$name" --ignore-not-found -o name)
 [[ -z $absent ]]
done
for ns in trg31-system trg31-protected trg31-controls;do
 k -n "$ns" get pods -o json |jq -e '(.items|length)==0' >/dev/null
 k -n "$ns" get role,rolebinding -o json |jq -e --arg r "$run" '
 all(.items[]; .metadata.labels["trg32.io/pilot"]!=$r)' >/dev/null
 k -n "$ns" get cm trg31-probes -o json |jq -ce --arg run "$run" --slurpfile b "$old" --arg n "$ns" '
 select(.metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and .immutable!=true and
 (.metadata.ownerReferences//[]|length)==0 and (.binaryData//{})=={} and .data=={"plan.json":$b[0].plan} and
 .metadata.uid==$b[0].probes[$n].uid and .metadata.resourceVersion==$b[0].probes[$n].rv)|
 {ns:$n,uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$tmp/$ns.probe"
 k -n "$ns" get deployments -o json |jq -ce --arg run "$run" --slurpfile c "$cfg" --slurpfile b "$old" --arg n "$ns" '
 select(([.items[].metadata.name]|sort)==([$b[0].deployments[]|select(.ns==$n)|.name]|sort) and
 all(.items[]; . as $d| .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .spec.replicas==0 and (.status.replicas//0)==0 and
 .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$b[0].node and
 .spec.selector.matchLabels["app.kubernetes.io/name"]==.metadata.name and
 (.spec.template.spec.containers|length)==1 and
 (.metadata.name as $name|.spec.template.spec.containers[0].image==$c[0].images[if (["target","witness","client"]|index($name))!=null then "probe" else $name end]) and
 any($b[0].deployments[];.uid==$d.metadata.uid and .name==$d.metadata.name and .ns==$n)))|
 [.items[]|{name:.metadata.name,ns:$n,uid:.metadata.uid,generation:.metadata.generation,rv:.metadata.resourceVersion}]' > "$tmp/$ns.dep"
done
pro get cm trg31-anchor trg31-decision -o json|jq -ce --slurpfile b "$old" '
 select((.items|length)==2 and all(.items[];.metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .immutable!=true and (.binaryData//{})=={}))|
 [.items[]|{name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name)|select(.==$b[0].local)' > "$tmp/local"
pro get artifacttrustassessments.trust.trustgap.io assessment -o json |jq -ce --slurpfile b "$old" '
 select(.metadata.deletionTimestamp==null and .metadata.uid==$b[0].ata.uid and .spec==$b[0].ata.spec and
 .metadata.generation==$b[0].ata.generation and .status.trustState=="REVOKED" and .status.observedGeneration==.metadata.generation)|
 {uid:.metadata.uid,rv:.metadata.resourceVersion,generation:.metadata.generation,status}' > "$tmp/ata"
for kind in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io;do
 pro get "$kind" -o json|jq -e --slurpfile b "$old" '
 (.items|length)==1 and all(.items[];. as $o|.metadata.deletionTimestamp==null and
 any($b[0].policies[];.uid==$o.metadata.uid and .name==$o.metadata.name and .spec==$o.spec and
 .owners==$o.metadata.ownerReferences and .labels==$o.metadata.labels))' >/dev/null
done
scope
again=$(journal)
[[ $again == "$(<"$tmp/journal")" ]]
jq -sc 'add|sort_by(.name)' "$tmp/"*.dep > "$tmp/deps"
jq -sc 'sort_by(.ns)' "$tmp/"*.probe > "$tmp/probes"
jq -nc --arg run "$run" --slurpfile i "$inv" --slurpfile j "$tmp/journal" --slurpfile loc "$tmp/local" --slurpfile a "$tmp/ata" --slurpfile d "$tmp/deps" --slurpfile p "$tmp/probes" '
 {run:$run,kind:"prefix-32-quiesced-v1",inventory:$i[0],journal:$j[0],local:$loc[0],ata:$a[0],deployments:$d[0],probes:$p[0]}'
