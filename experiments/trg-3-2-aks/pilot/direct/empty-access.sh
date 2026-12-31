#!/bin/bash
# Early withdrawal for the isolated failed pilot only. Never removes state, a namespace or a pin.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
[[ $# == 0 ]]
hash=$(sha256sum SHA256SUMS)
hash=${hash%% *}
[[ $hash == "$COPY_A_SHA256" && $hash == "$COPY_B_SHA256" && $hash =~ ^[0-9a-f]{64}$ ]]
sha256sum --quiet -c SHA256SUMS
cfg=settings.json;inv=inventory.json
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
jq -e --arg run "$run" '.run==$run and .stage=="captured" and .purpose=="partial-failure-only"' failure.json >/dev/null
k(){ kubectl --request-timeout=24s "$@"; }
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in system protected controls;do
   case $ns in protected) key=namespace;;*) key=$ns;;esac
   k get namespace "trg31-$ns" -o json|jq -e --arg r "$run" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i "$inv" '
   .metadata.uid==$i[0].node_uids[0] and .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null' >/dev/null
 k -n trg31-system get cm "$run" -o json|jq -e --slurpfile i "$inv" '.metadata.uid==$i[0].journal_uid' >/dev/null
}
one(){
 jq -er --arg n "$2" --arg kind "$3" --arg r "$run" '
 [.[]|select(.kind==$kind and .name==$n and .labels["trg32.io/pilot"]==$r)]|
 if length==0 then "" elif length==1 then .[0].uid else error("duplicate") end' "$1.json"
}
empty(){
 local line
 for _ in {1..25};do
  line=$(k -n "$1" get pods -l "app.kubernetes.io/name=$2" -o name)
  if [[ -z $line ]];then return;fi
  sleep 2
 done
 return 3
}
zero(){
 local space=$1 name=$2 uid live patch role
 uid=$(one "$space" "$name" Deployment)
 live=$(k -n "$space" get deployment "$name" --ignore-not-found -o json)
 if [[ -z $live ]];then empty "$space" "$name";return;fi
 [[ $uid =~ ^[0-9a-f-]{36}$ ]]
 role=$name
 case "$name" in
  target) [[ $uid == "$(jq -er .workload_uid "$inv")" ]];role=probe;;
  client|witness) role=probe;;
  source|controller|webhook|observer) ;;
  *) exit 3;;
 esac
 patch=$(jq -ce --arg uid "$uid" --arg r "$run" --arg n "$name" --arg key "$role" --slurpfile c "$cfg" '
 select(.metadata.uid==$uid and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .spec.selector.matchLabels["app.kubernetes.io/name"]==$n and
 .spec.template.spec.containers[0].image==$c[0].images[$key] and (.spec.replicas==0 or .spec.replicas==1))|
 if .spec.replicas==0 then [] else
 [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
 {op:"test",path:"/spec/replicas",value:1},{op:"replace",path:"/spec/replicas",value:0}] end' <<<"$live")
 if [[ $patch != '[]' ]];then k -n "$space" patch deployment "$name" --type=json -p "$patch" -o name >&2;fi
 empty "$space" "$name"
}
drop(){
 local path=$1 uid=$2 rv=$3
 [[ $uid =~ ^[0-9a-f-]{36}$ && -n $rv ]]
 jq -nc --arg uid "$uid" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}'|
 k delete --raw="$path" -f - >/dev/null
}
pod(){
 local role=$1 name=$run-$1 uid live rv
 uid=$(one trg31-system "$name" Pod)
 live=$(k -n trg31-system get pod "$name" --ignore-not-found -o json)
 [[ -n $live ]] || return 0
 [[ $uid =~ ^[0-9a-f-]{36}$ ]]
 if [[ -s agent-created.jsonl ]];then
  jq -se --arg n "$name" --arg uid "$uid" 'any(.[];.name==$n and .uid==$uid)' agent-created.jsonl >/dev/null
 fi
 rv=$(jq -er --arg uid "$uid" --arg r "$run" --arg role "$role" --slurpfile c "$cfg" '
 select(.metadata.uid==$uid and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .spec.serviceAccountName==$role and .spec.containers[0].image==$c[0].images.agent and
 .spec.nodeSelector["kubernetes.io/hostname"]==$c[0].nodes[0] and .spec.restartPolicy=="Never")|.metadata.resourceVersion' <<<"$live")
 drop "/api/v1/namespaces/trg31-system/pods/$name" "$uid" "$rv"
 for _ in {1..20};do
  live=$(k -n trg31-system get pod "$name" --ignore-not-found -o name)
  if [[ -z $live ]];then return;fi
  sleep 1
 done
 return 3
}
global(){
 local kind=$1 name=$2 path=$3 live meta
 live=$(k get "$kind" "$name" --ignore-not-found -o json)
 [[ -n $live ]] || return 0
 meta=$(jq -ce --arg r "$run" --slurpfile a "$kind.json" '
 select(.metadata.uid==$a[0].metadata.uid and .metadata.labels["trg32.io/pilot"]==$r and
 .metadata.deletionTimestamp==null and .webhooks==$a[0].webhooks and .roleRef==$a[0].roleRef and
 .rules==$a[0].rules and .subjects==$a[0].subjects and (.metadata.ownerReferences//[]|length)==0)|.metadata' <<<"$live")
 if [[ $kind == validatingwebhook* ]];then
  jq -e --slurpfile c "$cfg" '
  (.webhooks|length)==1 and .webhooks[0].clientConfig.caBundle==$c[0].webhook_ca and
  .webhooks[0].namespaceSelector.matchLabels=={"kubernetes.io/metadata.name":"trg31-protected"}' <<<"$live" >/dev/null
 fi
 drop "$path/$name" "$(jq -er .uid <<<"$meta")" "$(jq -er .resourceVersion <<<"$meta")"
 live=$(k get "$kind" "$name" --ignore-not-found -o name)
 [[ -z $live ]]
}
scope
# Failed startup only. No claim that normal retirement succeeded. No deletion of a file, map or pin.
empty_hash=$(sha256sum empty.json)
empty_hash=${empty_hash%% *}
[[ $empty_hash == "$EMPTY_A_SHA256" && $empty_hash == "$EMPTY_B_SHA256" && $empty_hash =~ ^[0-9a-f]{64}$ ]]
[[ $REGISTRY =~ ^[a-z0-9]{5,50}\.azurecr\.io$ ]]
img=$REGISTRY/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824
source_hash=$(sha256sum empty_check.py)
agent_uid=$(one trg31-system "$run-agent" Pod)
[[ $agent_uid =~ ^[0-9a-f-]{36}$ ]]
puid=$(jq -er --arg run "$run" --arg digest "$hash" --arg src "${source_hash%% *}" --arg img "$img" --arg agent_uid "$agent_uid" \
 --slurpfile i "$inv" --slurpfile a agent-created.jsonl '
 select(.run==$run and .archives_sha256==$digest and .probe_sha256==$src and .image==$img and
 .boot==$i[0].boots[0] and .purpose=="read-only-check-after-early-failure" and .retirement=="not-certified" and
 .pod==$a[0].target_uid and .pod==$a[1].target_uid and ($a|length)==2 and
 ([$a[] | select(.name==$run+"-agent")|.uid]==[$agent_uid]) and
 .probe.version=="trg32-readonly-v1" and .probe.boot_verified==true and .probe.empty_verified==true and
 .probe.first==.probe.second and .probe.first.gates.secure==true and .probe.first.gates.count==0 and
 .probe.first.gates.ro==true and .probe.first.state.ro==true and .probe.first.pins.ro==true and
 .probe.first.pins.fs=="bpf" and .probe.first.pins.secure==true and
 (.probe.first.pins.count==0 or (.probe.first.pins.count==1 and .probe.first.pins.trg32.secure==true and
 .probe.first.pins.trg32.count==0))) | .audit_uid' empty.json)
[[ $puid =~ ^[0-9a-f-]{36}$ ]]
remaining=$(k -n trg31-protected get pods -o name)
[[ -z $remaining ]]
k -n trg31-protected get deployment target -o json |jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].workload_uid and .spec.replicas==0 and (.status.replicas//0)==0 and .metadata.deletionTimestamp==null' >/dev/null
k -n trg31-system get pods -o json |jq -e --arg r "$run" '
 all(.items[]; .metadata.name!=$r+"-agent" and .spec.serviceAccountName!="agent" and
 .metadata.labels["app.kubernetes.io/name"]!="controller")' >/dev/null
live=$(k -n trg31-system get pod "$run-audit" --ignore-not-found -o json)
if [[ -n $live ]];then
 rv=$(jq -er --arg id "$puid" --arg r "$run" --arg node "$node" --arg img "$img" --rawfile code empty_check.py '
 select(.metadata.uid==$id and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .status.phase=="Succeeded" and .spec.nodeName==$node and
 .spec.restartPolicy=="Never" and .spec.automountServiceAccountToken==false and (.spec.containers|length)==1 and
 .spec.containers[0].command==["python3","-I","-B","-c",$code] and .spec.containers[0].image==$img and
 .status.containerStatuses[0].restartCount==0 and all(.spec.containers[0].volumeMounts[];.readOnly==true)) |
 .metadata.resourceVersion' <<<"$live")
 k -n trg31-system logs "$run-audit" -c audit |jq -se --slurpfile e empty.json '.==[$e[0].probe]' >/dev/null
 drop "/api/v1/namespaces/trg31-system/pods/$run-audit" "$puid" "$rv"
 gone=$(k -n trg31-system get pod "$run-audit" --ignore-not-found -o name)
 [[ -z $gone ]]
fi
pod retire
global validatingwebhookconfigurations.admissionregistration.k8s.io trg31-guard /apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations
zero trg31-system webhook
global clusterrolebindings.rbac.authorization.k8s.io "$run" /apis/rbac.authorization.k8s.io/v1/clusterrolebindings
global clusterroles.rbac.authorization.k8s.io "$run" /apis/rbac.authorization.k8s.io/v1/clusterroles
for ns in trg31-system trg31-controls trg31-protected;do
 for kind in RoleBinding Role;do
  res=${kind,,}s
  jq -r --arg kind "$kind" --arg r "$run" '.[]|select(.kind==$kind and .labels["trg32.io/pilot"]==$r)|.name' "$ns.json" |
  while read -r name;do
   [[ $name =~ ^(controller|webhook|observer|agent|retire|trg32-journal-(controller|webhook|agent))$ ]]
   id=$(one "$ns" "$name" "$kind")
   obj=$(k -n "$ns" get "$res" "$name" --ignore-not-found -o json)
   [[ -n $obj ]] || continue
   rv=$(jq -er --arg r "$run" --arg id "$id" --slurpfile a "$ns.json" '
    . as $obj|select(.metadata.uid==$id and .metadata.labels["trg32.io/pilot"]==$r and
      any($a[0][];.uid==$id and .subjects==$obj.subjects and .rules==$obj.rules and .roleRef==$obj.roleRef))|
    .metadata.resourceVersion' <<<"$obj")
   drop "/apis/rbac.authorization.k8s.io/v1/namespaces/$ns/$res/$name" "$id" "$rv"
   gone=$(k -n "$ns" get "$res" "$name" --ignore-not-found -o name)
   [[ -z $gone ]]
  done
 done
done
scope
echo "verified withdrawal of named permissions; no namespace, journal, state or Secret removed"


