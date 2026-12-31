#!/bin/bash
# Withdraw only the owned C04 workloads. Native retire.sh alone checks link detachment and unpins.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
action=$1
[[ $action == quiesce || $action == access ]]
hash=$(sha256sum SHA256SUMS)
hash=${hash%% *}
[[ $hash == "$SNAP_A_SHA256" && $hash == "$SNAP_B_SHA256" && $hash =~ ^[0-9a-f]{64}$ ]]
[[ $COPY_A_SHA256 =~ ^[0-9a-f]{64}$ && $COPY_A_SHA256 == "$COPY_B_SHA256" ]]
sha256sum --quiet -c SHA256SUMS
cfg=settings.json;inv=inventory.json
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
[[ $run == trg32-pilot-c-02 ]]
jq -e --arg h "$COPY_A_SHA256" --arg run "$run" '.run==$run and .stage=="captured" and .purpose=="withdraw-after-capture" and .archives_sha256==$h' closure.json >/dev/null
jq -e --arg h "$COPY_A_SHA256" --arg r "$run" '
 .scope=="private-capture-transport-only" and .capture_sha256==$h and .run==$r and (.fragments|length)>0' transport.json >/dev/null
jq -e --arg r "$run" --slurpfile c settings.json '
 .scope==$r and .attempt=="trg32-pilot-c-04" and .retry_of=="trg32-pilot-c-03" and .agent==$c[0].images.agent' retry.json >/dev/null
retire_sum=$(sha256sum retire.sh)
[[ ${retire_sum%% *} == ce4f0c3ac10339ff0731a22e21c95df48e76b2d9c0b5397dea753b7710e070df ]]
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
if [[ $action == quiesce ]];then
 zero trg31-protected target
 remaining=$(k -n trg31-protected get pods -o name)
 [[ -z $remaining ]]
 zero trg31-controls client
 zero trg31-controls witness
 zero trg31-system observer
 zero trg31-system controller
 zero trg31-system source
 pod agent
 export COPY_A_SHA256 COPY_B_SHA256 KUBE_SYSTEM_UID
 bash retire.sh settings.json inventory.json agent-created.jsonl
 exit
fi
# Do not remove the guarded withdrawal path before a successful, separately saved retire.
remaining=$(k -n trg31-protected get pods -o name)
[[ -z $remaining ]]
k -n trg31-protected get deployment target -o json |jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].workload_uid and .spec.replicas==0 and (.status.replicas//0)==0' >/dev/null
remain=$(k -n trg31-system get pod "$run-agent" --ignore-not-found -o name)
[[ -z $remain ]]
prior_agent=$(one trg31-system "$run-agent" Pod)
[[ -n $prior_agent && -s agent-created.jsonl ]]
receipt=$(sha256sum retire.json)
[[ ${receipt%% *} == "$RETIRE_A_SHA256" && $RETIRE_A_SHA256 == "$RETIRE_B_SHA256" ]]
if [[ -n $prior_agent ]];then
 [[ -s retire.json && -s agent-created.jsonl ]]
 jq -e --arg h "$COPY_A_SHA256" --arg r "$run" --slurpfile a agent-created.jsonl '
 .archives_sha256==$h and .run==$r and .retire_exit==0 and .pod==$a[0].target_uid and
 (.archives_sha256|test("^[0-9a-f]{64}$"))' retire.json >/dev/null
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
