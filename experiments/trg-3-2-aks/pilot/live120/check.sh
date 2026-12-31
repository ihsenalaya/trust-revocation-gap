#!/bin/bash
# Assert both historical scopes at rest. No API writes.
set -euo pipefail
shopt -s inherit_errexit
umask 077
cfg=settings.json; inv=inventory.json
run=$(jq -er '.run|select(.=="trg32-pilot-c-02" or .=="trg32-pilot-c-09")' "$inv")
[[ $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" --slurpfile b basis.json '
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
   k get namespace "trg31-$ns" -o json|jq -e --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-02" and
   .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
 done
 for index in 0 1;do
   node=$(jq -er --argjson j "$index" '.nodes[$j]' "$inv")
   [[ $node =~ ^aks-[a-z0-9-]+$ ]]
   k get node "$node" -o json|jq -e --slurpfile i "$inv" --argjson j "$index" '
   .metadata.uid==$i[0].node_uids[$j] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[$j] and
   .status.nodeInfo.bootID==$i[0].boots[$j] and .metadata.deletionTimestamp==null and
   any(.status.conditions[];.type=="Ready" and .status=="True") and all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
 done
}
# BEGIN PEER
guard_host(){
 local branch=$1 mode=$2 key item kind
 key=$(jq -er --arg branch "$branch" '.[$branch].scope' basis.json)
 sys get cm "$key" -o json|jq -e --arg b "$branch" --arg r "$key" --slurpfile ref basis.json '
   .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and
   (.metadata.ownerReferences//[])==[] and .immutable!=true and (.binaryData//{})=={} and
   (.data.record|fromjson|.State=="REVOKED") and {uid:.metadata.uid,rv:.metadata.resourceVersion,data}==$ref[0][$b].journal' >/dev/null
 item=$(jq -er --arg b "$branch" '.[$b].target' basis.json)
 pro get deployment "$item" -o json|jq -e --arg b "$branch" --slurpfile ref basis.json '
   $ref[0][$b] as $x | .metadata.deletionTimestamp==null and .metadata.uid==$x.uid and
   .metadata.labels["trg32.io/pilot"]==$x.scope and (.metadata.ownerReferences//[])==[] and
   .spec.template==$x.template and .spec.replicas==0 and (.status.replicas//0)==0' >/dev/null
 item=$(jq -er --arg b "$branch" '.[$b].assessment' basis.json)
 pro get artifacttrustassessments.trust.trustgap.io "$item" -o json|jq -ce --arg b "$branch" --slurpfile ref basis.json '
   $ref[0][$b].ata as $a|select(.metadata.deletionTimestamp==null and .metadata.uid==$a.uid and .spec==$a.spec and
   .metadata.generation==$a.generation and .status.trustState=="REVOKED" and .status.observedGeneration==.metadata.generation)|
   {uid:.metadata.uid,rv:.metadata.resourceVersion,generation:.metadata.generation,status}' > "$work/$branch-ata.json"
 for item in $(jq -er --arg b "$branch" '.[$b].local[].name' basis.json);do
  pro get cm "$item" -o json|jq -e --arg b "$branch" --slurpfile ref basis.json '
   .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[])==[] and .immutable!=true and (.binaryData//{})=={} and
   ({name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data} as $x|any($ref[0][$b].local[];.==$x))' >/dev/null
 done
 for kind in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io;do
  pro get "$kind" -o json|jq -e --arg mode "$mode" --slurpfile b basis.json '
   def matches($pol): . as $o|
     .metadata.deletionTimestamp==null and any($pol[];.uid==$o.metadata.uid and .name==$o.metadata.name and
       .spec==$o.spec and .owners==$o.metadata.ownerReferences and .labels==$o.metadata.labels);
   ([.items[]|select(matches($b[0].sibling.policies))]|length)==1 and
   (if $mode=="both" then (.items|length)==2 and ([.items[]|select(matches($b[0].own.policies))]|length)==1
    else $mode=="sibling" and (.items|length)==1 end)' >/dev/null
 done
}
# END PEER
work=$tmp
scope
guard_host sibling both
guard_host own both
for kind in validatingwebhookconfiguration clusterrole clusterrolebinding; do
 name=trg32-pilot-c-02
 if [[ $kind == validatingwebhookconfiguration ]]; then name=trg31-guard;fi
 absent=$(k get "$kind" "$name" --ignore-not-found -o name)
 [[ -z $absent ]]
done
proj=$(jq -er '.own.project' basis.json)
for ns in trg31-system trg31-protected trg31-controls;do
 k -n "$ns" get pods,roles,rolebindings,replicasets -o json |jq -e 'all(.items[];
    if .kind=="Pod" then false elif .kind=="ReplicaSet" then .metadata.deletionTimestamp==null and .spec.replicas==0 and (.status.replicas//0)==0
    else .metadata.labels["trg32.io/pilot"]!="trg32-pilot-c-02" and .metadata.labels["trg32.io/pilot"]!="trg32-pilot-c-09" end)' >/dev/null
 k -n "$ns" get cm "$proj" -o json |jq -ce --arg run "$run" --slurpfile b basis.json --arg n "$ns" '
 select(.metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and .immutable!=true and
 (.metadata.ownerReferences//[]|length)==0 and (.binaryData//{})=={} and .data=={"plan.json":$b[0].plan} and
 .metadata.uid==$b[0].probes[$n].uid and .metadata.resourceVersion==$b[0].probes[$n].rv)|
 {ns:$n,uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$tmp/$ns.probe"
 k -n "$ns" get deployments -o json | jq -ce --slurpfile b basis.json --arg n "$ns" '
 select(([.items[].metadata.name]|sort)==([$b[0].base|to_entries[]|select(.value.ns==$n)|.key]|sort) and
 all(.items[]; . as $d| $b[0].base[.metadata.name] as $pin|
  .metadata.labels["trg32.io/pilot"]==$pin.owner and .metadata.uid==$pin.uid and .metadata.deletionTimestamp==null and
  (.metadata.ownerReferences//[])==[] and .spec.replicas==0 and (.status.replicas//0)==0 and
  (.spec==$pin.spec or ($pin.spec==null and .spec.template==$pin.template))))|
 [.items[]|{name:.metadata.name,ns:$n,uid:.metadata.uid,generation:.metadata.generation,rv:.metadata.resourceVersion,spec}]' > "$tmp/$ns.dep"
done
actual=$(jq -ceS '.[]|select(.name=="target")|.spec|.template.spec.nodeSelector["kubernetes.io/hostname"]=""' "$tmp/trg31-protected.dep" |sha256sum|cut -d' ' -f1)
[[ $actual == "$(jq -er .original_target_sha256 basis.json)" ]]
guard_host own both
guard_host sibling both
scope
jq -sc 'add|sort_by(.name)' "$tmp/"*.dep > "$tmp/deps"
jq -sc 'sort_by(.ns)' "$tmp/"*.probe > "$tmp/probes"
jq -nc --arg run "$run" --slurpfile i "$inv" --slurpfile b basis.json --slurpfile a "$tmp/own-ata.json" --slurpfile d "$tmp/deps" --slurpfile p "$tmp/probes" '
 $b[0] as $x | [$d[0][]|select(.name!=$x.sibling.target)] as $owned |
 {run:$run,kind:"prefix-32-quiesced-v1",inventory:$i[0],journal:$x.journal,local:$x.own.local,ata:$a[0],
 deployments:[$owned[]|del(.spec)],probes:$p[0],deployed:($x.next+{($x.own.target):($owned[]|select(.name==$x.own.target)|{uid,ns,spec})})}'
