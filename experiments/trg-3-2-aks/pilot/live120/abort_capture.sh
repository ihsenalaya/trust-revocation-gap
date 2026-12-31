#!/bin/bash
# Interrupted C12 only. Not a traffic measurement.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=settings.json;inv=inventory.json
for f in settings.json inventory.json status.json agent-created.jsonl driver.json observer.json client.json target.json witness.json source.json guard.json;do [[ -s $f && ! -L $f ]];done
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
jq -e --arg run "$run" '.run==$run and .exit==0 and .stage=="activated"' status.json >/dev/null
jq -e --arg run "$run" '.run==$run and .exit==1 and .stage=="prepare"' driver.json >/dev/null
k(){ kubectl --request-timeout=8s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
work=$(mktemp -d)
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in system protected controls;do
   case $ns in protected) key=namespace;;*) key=$ns;;esac
   k get namespace "trg31-$ns" -o json|jq -e --arg r "trg32-pilot-c-02" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and
   ($key!="namespace" or (.metadata.labels|.["kubernetes.io/metadata.name"]=="trg31-protected" and
    .["kubernetes.azure.com/managedby"]!="aks" and .["control-plane"]!="true")) and .metadata.deletionTimestamp==null' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i "$inv" '
   .metadata.uid==$i[0].node_uids[0] and .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null' >/dev/null
 k get validatingwebhookconfiguration trg31-guard -o json|jq -e --slurpfile g guard.json --slurpfile c "$cfg" '
 .metadata.uid==$g[0].uid and .metadata.resourceVersion==$g[0].rv and .metadata.deletionTimestamp==null and
 .metadata.labels["trg32.io/pilot"]==$c[0].run and (.webhooks|length)==1 and
 (.webhooks[0]|.name=="guard.trg31.io" and .failurePolicy=="Fail" and .clientConfig.caBundle==$c[0].webhook_ca and
 .namespaceSelector==$g[0].selector and .namespaceSelector.matchLabels=={"kubernetes.io/metadata.name":"trg31-protected"} and
 .matchConditions==null and (.objectSelector==null or .objectSelector=={}))' >/dev/null
}
scope
obs=$(jq -er .metadata.name observer.json)

[[ $run == trg32-pilot-c-09 ]]
sys get cm "$run" -o json|jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].journal_uid and (.data.record|fromjson|.State=="REVOKED" and .Generation>65)' >/dev/null
for ns in trg31-system trg31-controls trg31-protected;do
 k -n "$ns" get cm trg31-probes-b -o json|jq -ce --slurpfile h "hold-$ns.json" --arg run "$run" --arg n "$ns" '
   select(.metadata.uid==$h[0].uid and .metadata.resourceVersion==$h[0].rv and .data=={"plan.json":"{}"} and
   .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null)|
   {ns:$n,uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$work/hold-$ns.json"
done
cp settings.json inventory.json status.json agent-created.jsonl driver.json guard.json "$work/"
for role in client target witness observer source webhook controller agent;do
 con=$role
 case $role in
  client|witness) ns=trg31-controls;con=app;;
  target) ns=trg31-protected;con=app;;
  *) ns=trg31-system;;
 esac
 case $role in
  agent) name=$run-agent;uid=$(jq -ser '.[0].uid' agent-created.jsonl);;
  webhook|controller)
   p=$(sys get pods -l "app.kubernetes.io/name=$role" -o json|jq -ce 'select((.items|length)==1)|.items[0]')
   name=$(jq -er .metadata.name <<<"$p")
   uid=$(jq -er .metadata.uid <<<"$p")
   if [[ $role == webhook ]];then [[ $uid == "$(jq -er .uid webhook.json)" ]];fi;;
  source) name=$(jq -er .name source.json);uid=$(jq -er .uid source.json);;
  *) name=$(jq -er .metadata.name "$role.json");uid=$(jq -er .metadata.uid "$role.json");;
 esac
 key=$role
 if [[ $con == app ]];then key=probe;fi
 k -n "$ns" get pod "$name" -o json|jq -ce --arg uid "$uid" --arg key "$key" --slurpfile c "$cfg" '
  select(.metadata.uid==$uid and .metadata.deletionTimestamp==null and .spec.nodeName==$c[0].nodes[0] and
   .spec.containers[0].image==$c[0].images[$key])|del(.metadata.managedFields)' > "$work/$role.json"
 case "$role" in client|target|witness|observer)
    k -n "$ns" logs "$name" -c "$con" -p > "$work/$role.previous.log" || exit 4;;
 esac
 k -n "$ns" logs "$name" -c "$con" > "$work/$role.jsonl"
 current=$(k -n "$ns" get pod "$name" -o jsonpath='{.metadata.uid}')
 [[ $uid == "$current" ]]
done
sys get cm "$run" -o json|jq -ce --slurpfile i "$inv" 'select(.metadata.uid==$i[0].journal_uid)|del(.metadata.managedFields)' > "$work/journal.json"
for cm in trg31-anchor trg31-decision;do pro get cm "$cm-b" -o json|jq -c 'del(.metadata.managedFields)' > "$work/$cm.json";done
pro get artifacttrustassessments.trust.trustgap.io assessment-b -o json|jq -ce --slurpfile i "$inv" 'select(.metadata.uid==$i[0].assessment_uid)|del(.metadata.managedFields)' > "$work/assessment.json"
pro get networkpolicies.networking.k8s.io trustgap-quarantine-target-b --ignore-not-found -o json |jq -c 'del(.metadata.managedFields)' > "$work/np.json"
pro get ciliumnetworkpolicies.cilium.io trg31-deny-target-b --ignore-not-found -o json |jq -c 'del(.metadata.managedFields)' > "$work/cnp.json"
scope
(cd "$work";sha256sum ./*.json ./*.jsonl ./*.log > SHA256SUMS)
jq -e '.data.state=="REVOKED" and .data.operational=="applied"' "$work/trg31-decision.json" >/dev/null
bundle=$(tar cf - -C "$work" .| kubectl --request-timeout=90s -n trg31-system exec -i "$obs" -c observer -- python3 -I -B -S -c '
import gzip,sys,shutil
with gzip.GzipFile(fileobj=sys.stdout.buffer,mode="wb",mtime=0,compresslevel=5) as f:
 shutil.copyfileobj(sys.stdin.buffer,f)'|base64 -w0)
total=$(((${#bundle}+319999)/320000))
sha=$(printf '%s' "$bundle"|base64 -d|sha256sum)
sha=${sha%% *}
[[ $sha =~ ^[0-9a-f]{64}$ && $total -le 40 && $total -ge 1 ]]
for ((ix=0;ix<total;ix++));do
 off=$((ix*320000))
 part=${bundle:off:320000}
 name=trg32-pilot-c-12-archive-$ix
 cmid=$(printf '%s' "$part"|jq -Rsc --arg n "$name" --arg r "$run" --arg h "$sha" --argjson i "$ix" --argjson t "$total" '
 {apiVersion:"v1",kind:"ConfigMap",immutable:true,metadata:{name:$n,namespace:"trg31-system",
  labels:{"trg32.io/pilot":$r},annotations:{"trg32.io/archive-sha256":$h,"trg32.io/part":($i|tostring),"trg32.io/parts":($t|tostring)}},data:{part:.}}'|
 sys create -f - -o json|jq -er --arg n "$name" --arg h "$sha" '
 select(.metadata.name==$n and .metadata.namespace=="trg31-system" and .immutable==true and
 .metadata.annotations["trg32.io/archive-sha256"]==$h)|.metadata.uid')
 jq -nc --arg n "$name" --arg u "$cmid" --arg h "$sha" --argjson i "$ix" --argjson t "$total" '
  {kind:"trg32-private-tgz",name:$n,namespace:"trg31-system",uid:$u,sha256:$h,index:$i,parts:$t}'
done
