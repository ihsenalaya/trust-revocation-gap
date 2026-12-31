#!/bin/bash
# C07 failed at the source-grant boundary. No target, no host attachment.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
stage=inputs
trap 'rc=$?; if ((rc!=0)); then echo "C07 refusal $stage, line $LINENO" >&2;fi' EXIT
[[ $# == 1 && ( $1 == snapshot || $1 == restore ) ]]
run=trg32-pilot-c-02
d=scope07.json
[[ $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ && $SCOPE_SHA256 =~ ^[a-f0-9]{64}$ ]]
digest(){ sha256sum "$1" | cut -d' ' -f1; }
[[ $(digest "$d") == "$SCOPE_SHA256" ]]
q(){ jq -ce --slurpfile x "$d" "$@"; }
q --arg cl "$KUBE_SYSTEM_UID" '
 .inventory.cluster_uid==$cl and .attempt=="trg32-pilot-c-07" and .run=="trg32-pilot-c-02" and
 .incident=="b8ee192f3ced5ab6c5d7f740c178a5b260f0f7ed907c1112fc75f522fe1b5fb0" and
 (.journal.data.record|fromjson|.Generation==197 and .State=="REVOKED") and
 (.rights|length)==20 and (.deployments|length)==7 and .inventory.nodes[0]!=.inventory.nodes[1]' "$d" >/dev/null
tmp=$(mktemp -d)
k(){ kubectl --request-timeout=16s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
spaces=(trg31-protected trg31-system trg31-controls)
nodes=()
for index in 0 1; do
 node=$(jq -er --argjson j "$index" '.inventory.nodes[$j]' "$d")
 [[ $node =~ ^aks-[a-z0-9-]+$ ]]
 nodes+=("$node")
done
journal(){
 sys get configmap "$run" -o json|q '
 .metadata.labels["trg32.io/pilot"]==$x[0].run and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .immutable!=true and (.binaryData//{})=={} and
 {uid:.metadata.uid,rv:.metadata.resourceVersion,data}==$x[0].journal' >/dev/null
}
boundary(){
 stage=boundary
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in "${spaces[@]}";do
  k get namespace "$ns" -o json|q --arg n "$ns" '
   .metadata.uid==$x[0].inventory[{"trg31-protected":"namespace_uid","trg31-system":"system_uid","trg31-controls":"controls_uid"}[$n]]
   and .metadata.labels["trg32.io/pilot"]==$x[0].run and .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
  k -n "$ns" get cm trg31-probes -o json|q --arg n "$ns" '
   .metadata.labels["trg32.io/pilot"]==$x[0].run and .metadata.deletionTimestamp==null and .metadata.uid==$x[0].probes[$n].uid
   and .metadata.resourceVersion==$x[0].probes[$n].rv and .data=={"plan.json":"{}"} and (.binaryData//{})=={}' >/dev/null
 done
 for j in 0 1;do
  k get node "${nodes[$j]}" -o json|q --argjson j "$j" '
   .metadata.uid==$x[0].inventory.node_uids[$j] and .status.nodeInfo.bootID==$x[0].inventory.boots[$j] and
   .metadata.labels["kubernetes.io/hostname"]==$x[0].inventory.nodes[$j] and .metadata.deletionTimestamp==null' >/dev/null
 done
 journal
 pro get cm trg31-anchor trg31-decision -o json|q '
  (.items|length)==2 and all(.items[];.metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0) and
  ([.items[]|{name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name))==$x[0].local' >/dev/null
 pro get artifacttrustassessments.trust.trustgap.io assessment -o json|q '
  .metadata.deletionTimestamp==null and .metadata.uid==$x[0].ata.uid and .spec==$x[0].ata.spec and
  .metadata.generation==$x[0].ata.generation and .status.trustState=="REVOKED" and .status.observedGeneration==.metadata.generation' >/dev/null
 for kind in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io;do
  pro get "$kind" -o json|q '
   (.items|length)==1 and all(.items[];. as $o|.metadata.deletionTimestamp==null and
    any($x[0].policies[];.uid==$o.metadata.uid and .name==$o.metadata.name and .spec==$o.spec and
    .owners==$o.metadata.ownerReferences and .labels==$o.metadata.labels))' >/dev/null
 done
}
all_empty(){
 for ns in "${spaces[@]}";do k -n "$ns" get pods -o json|jq -e '(.items|length)==0' >/dev/null;done
}
guard(){
 k get validatingwebhookconfiguration trg31-guard -o json|q '
  select(.metadata.uid==$x[0].guard.uid and .metadata.resourceVersion==$x[0].guard.rv and
    .metadata.labels["trg32.io/pilot"]==$x[0].run and .metadata.deletionTimestamp==null and
    (.metadata.ownerReferences//[]|length)==0 and (.webhooks|length)==1 and
    (.webhooks[0]+{objectSelector:(.webhooks[0].objectSelector//{})})==$x[0].webhook)|
  {uid:.metadata.uid,rv:.metadata.resourceVersion}'
}
rights(){
 for ns in "${spaces[@]}";do
   k -n "$ns" get role,rolebinding -l "trg32.io/pilot=$run" -o json |jq -c '.items[]'
 done
 for typ in clusterrole clusterrolebinding;do k get "$typ" "$run" -o json|jq -ce .;done
}
owned(){
 q -s '
 def shape:{kind,apiVersion,name:.metadata.name,ns:(.metadata.namespace//""),labels:.metadata.labels,rules,roleRef,subjects};
 select(length==20 and all(.[];.metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0 and
    (.metadata.uid|test("^[a-f0-9-]{36}$")) and (.metadata.resourceVersion|length)>0) and
    (map(.metadata.uid)|unique|length)==20 and
    (map(shape)|sort_by(.kind,.ns,.name))==($x[0].rights|map(shape)|sort_by(.kind,.ns,.name)))|
 map({kind,name:.metadata.name,ns:(.metadata.namespace//""),uid:.metadata.uid,rv:.metadata.resourceVersion})|sort_by(.kind,.ns,.name)'
}
select_deploy(){
 q --arg ns "$1" --arg name "$2" --argjson replicas "$3" --arg node "$4" '
  ($x[0].deployments[]|select(.ns==$ns and .name==$name)) as $p|
  select(.metadata.uid==$p.uid and .metadata.name==$name and .metadata.namespace==$ns and .metadata.deletionTimestamp==null and
   .metadata.generation>=$p.generation and .metadata.labels["trg32.io/pilot"]==$x[0].run and (.metadata.ownerReferences//[]|length)==0 and
   .spec.replicas==$replicas and (.status.replicas//0)==$replicas and
   .spec.selector.matchLabels["app.kubernetes.io/name"]==$name and (.spec.template.spec.containers|length)==1 and
   .spec.template.spec.containers[0].image==$x[0].images[if (["target","client","witness"]|index($name))!=null then "probe" else $name end] and
   .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$node and
   ($name!="target" or (.spec|.template.spec.nodeSelector["kubernetes.io/hostname"]=$x[0].inventory.nodes[0])==$x[0].target))'
}
norm(){
 jq -cSe '.spec | .replicas=0 | .template.spec.nodeSelector["kubernetes.io/hostname"]=""' | sha256sum|cut -d' ' -f1
}
snapshot(){
 boundary
 stage=pods
 for ns in trg31-controls trg31-protected;do k -n "$ns" get pods -o json|jq -e '(.items|length)==0' >/dev/null;done
 sys get replicaset -o json > "$tmp/sets"
 sys get pods -o json|q --slurpfile rs "$tmp/sets" '
  [.items[]|. as $p|.metadata.labels["app.kubernetes.io/name"] as $n|
   select(.metadata.deletionTimestamp==null and (.metadata.ownerReferences|length)==1 and .metadata.ownerReferences[0].controller==true and
   .metadata.ownerReferences[0].kind=="ReplicaSet" and .spec.nodeName==$x[0].inventory.nodes[0] and
   (.spec.containers|length)==1 and .spec.containers[0].image==$x[0].images[$n] and
   ($n=="controller" or ($p.metadata.uid==$x[0].pods[$n].uid and .metadata.name==$x[0].pods[$n].name)) and
   any($rs[0].items[];.metadata.uid==$p.metadata.ownerReferences[0].uid and .metadata.deletionTimestamp==null and
   (.metadata.ownerReferences|length)==1 and .metadata.ownerReferences[0].controller==true and
   .metadata.ownerReferences[0].kind=="Deployment" and
   .metadata.ownerReferences[0].uid==($x[0].deployments[]|select(.name==$n)|.uid)))|
    {name:$n,uid:.metadata.uid}] as $ok|
    select((.items|length)==3 and ($ok|map(.name)|sort)==["controller","source","webhook"])|$ok|sort_by(.name)' > "$tmp/pods"
 stage=deployments
 : > "$tmp/deps"
 while read -r ns name;do
  replicas=0
  case $name in controller|source|webhook) replicas=1;; esac
  live=$(k -n "$ns" get deployment "$name" -o json|select_deploy "$ns" "$name" "$replicas" "${nodes[0]}")
  jq -ce --arg spec "$(norm <<<"$live")" '{name:.metadata.name,uid:.metadata.uid,ns:.metadata.namespace,spec:$spec,replicas:.spec.replicas,generation:.metadata.generation}' <<<"$live" >>"$tmp/deps"
 done < <(jq -er '.deployments[]|[.ns,.name]|@tsv' "$d")
 stage=guard
 guard > "$tmp/g"
 stage=rbac
 rights|owned > "$tmp/r"
 journal
 jq -cenS --arg h "$SCOPE_SHA256" --slurpfile p "$tmp/pods" --slurpfile g "$tmp/g" --slurpfile a "$tmp/r" --slurpfile d "$tmp/deps" '
  select(($d|length)==7)|{attempt:"trg32-pilot-c-07",stage:"source-grant",scope_sha256:$h,generation:197,guard:$g[0],pods:$p[0],rights:$a[0],deployments:$d}'
}
snapshot > "$tmp/pre"
if [[ $1 == snapshot ]];then cat "$tmp/pre";exit;fi
stage=receipts
[[ $SNAP_A_SHA256 =~ ^[a-f0-9]{64}$ && $SNAP_A_SHA256 == "$SNAP_B_SHA256" && $(digest snapshot07.json) == "$SNAP_A_SHA256" ]]
cmp -s "$tmp/pre" snapshot07.json
drop(){
 local path=$1 uid=$2 rv=$3
 [[ $uid =~ ^[0-9a-f-]{36}$ && -n $rv ]]
 jq -nc --arg uid "$uid" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}'|
  k delete --raw="$path" -f - >/dev/null
}
change(){
 local name=$1 from=$2 to=$3 replicas=$4 ns live hash patch result
 stage="placement-$name"
 ns=$(jq -er --arg n "$name" '.deployments[]|select(.name==$n)|.ns' snapshot07.json)
 hash=$(jq -er --arg n "$name" '.deployments[]|select(.name==$n)|.spec' snapshot07.json)
 live=$(k -n "$ns" get deployment "$name" -o json|select_deploy "$ns" "$name" "$replicas" "$from")
 [[ $(norm <<<"$live") == "$hash" ]]
 patch=$(jq -ce --arg old "$from" --arg new "$to" '
  [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
   {op:"test",path:"/spec/replicas",value:.spec.replicas},
   {op:"test",path:"/spec/template/spec/nodeSelector/kubernetes.io~1hostname",value:$old}] +
   (if $old==$new then [{op:"replace",path:"/spec/replicas",value:0}] else
    [{op:"replace",path:"/spec/template/spec/nodeSelector/kubernetes.io~1hostname",value:$new}] end)' <<<"$live")
 result=$(k -n "$ns" patch deployment "$name" --type=json -p "$patch" -o json)
 [[ $(norm <<<"$result") == "$hash" ]]
 jq -e --arg n "$to" --arg uid "$(jq -er .metadata.uid <<<"$live")" '
  .metadata.uid==$uid and .spec.replicas==0 and .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$n' <<<"$result" >/dev/null
 for _ in {1..40};do
  if k -n "$ns" get pods -l "app.kubernetes.io/name=$name" -o json|jq -e '(.items|length)==0' >/dev/null &&
   k -n "$ns" get deployment "$name" -o json|select_deploy "$ns" "$name" 0 "$to" >/dev/null;then return 0;fi
  sleep 1
 done
 return 3
}
journal
change controller "${nodes[0]}" "${nodes[0]}" 1
boundary
change source "${nodes[0]}" "${nodes[0]}" 1
stage=webhook
guard |cmp -s "$tmp/g" -
drop /apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/trg31-guard "$(jq -er .uid "$tmp/g")" "$(jq -er .rv "$tmp/g")"
absent=$(k get validatingwebhookconfiguration trg31-guard -o name --ignore-not-found)
[[ -z $absent ]]
change webhook "${nodes[0]}" "${nodes[0]}" 1
all_empty
boundary
for name in controller source webhook observer client witness target;do
 change "$name" "${nodes[0]}" "${nodes[1]}" 0
done
stage=rights
rights|owned|cmp -s "$tmp/r" -
for typ in ClusterRoleBinding RoleBinding ClusterRole Role;do
 while read -r kind name uid rv ns;do
  prefix=/apis/rbac.authorization.k8s.io/v1
  if [[ $typ == Role* ]];then
    [[ $ns =~ ^trg31-(controls|system|protected)$ ]]
    prefix="$prefix/namespaces/$ns"
  else
    [[ $name == "$run" && -z $ns ]]
  fi
  drop "$prefix/${kind,,}s/$name" "$uid" "$rv"
 done < <(jq -r --arg typ "$typ" '.[]|select(.kind==$typ)|[.kind,.name,.uid,.rv,.ns]|@tsv' "$tmp/r")
done
stage=post
for ns in "${spaces[@]}";do
 k -n "$ns" get role,rolebinding -l "trg32.io/pilot=$run" -o json |jq -e '(.items|length)==0' >/dev/null
done
for kind in clusterrole clusterrolebinding;do
 absent=$(k get "$kind" "$run" -o name --ignore-not-found);[[ -z $absent ]]
done
all_empty
boundary
jq -nc --arg scope "$SCOPE_SHA256" --arg snap "$SNAP_A_SHA256" '{attempt:"trg32-pilot-c-07",outcome:"aborted-before-activation",scope_sha256:$scope,snapshot_sha256:$snap,generation:197,withdrawn:true,plan:"hold",authorization:"REVOKED",target_replicas:0,restored_placements:7,agent_created:false}'
