#!/bin/bash
# Only reverse the six scalar technical template patches after a clean stand-down.
# No object deletion, no scale, no update to either target or to any signed decision.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
for f in prefix.json stage.json basis.json;do [[ -s $f && ! -L $f ]];done
[[ $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ && $PREFIX_A_SHA256 =~ ^[0-9a-f]{64}$ && $PREFIX_A_SHA256 == "$PREFIX_B_SHA256" ]]
[[ $(sha256sum prefix.json) == "$PREFIX_A_SHA256  prefix.json" ]]
[[ $(sha256sum stage.json) == "$(jq -er .stage_sha256 prefix.json)  stage.json" ]]
[[ $(sha256sum basis.json) == "$(jq -er .prior_state_sha256 prefix.json)  basis.json" ]]
jq -e --arg c "$KUBE_SYSTEM_UID" '
 .kind=="fresh-second/v1" and .scope=="trg32-pilot-c-09" and .inventory.cluster_uid==$c and
 (.deployed|keys)==["client","controller","observer","source","target-b","webhook","witness"]' prefix.json >/dev/null
k(){ kubectl --request-timeout=16s "$@"; }
absent(){
 local x
 x=$(k get "$1" "$2" --ignore-not-found -o name)
 [[ -z $x ]]
}
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 absent validatingwebhookconfiguration trg31-guard
 absent clusterrole trg32-pilot-c-02
 absent clusterrolebinding trg32-pilot-c-02
 local space key
 for space in system controls protected; do
  key=$space
  if [[ $key == protected ]]; then key=namespace;fi
  k get namespace "trg31-$space" -o json |jq -e --arg k "$key" --slurpfile p prefix.json '
   .metadata.uid==$p[0].inventory[$k+"_uid"] and .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-02" and
   .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
  k -n "trg31-$space" get pods,roles,rolebindings,deployments,replicasets -o json |
   jq -e 'all(.items[];
    if .kind=="Pod" then false
    elif .kind=="RoleBinding" or .kind=="Role" then
     (.metadata.labels["trg32.io/pilot"]!= "trg32-pilot-c-09" and .metadata.labels["trg32.io/pilot"]!= "trg32-pilot-c-02")
    else .metadata.deletionTimestamp==null and .spec.replicas==0 and (.status.replicas//0)==0 end)' >/dev/null
 done
 k -n trg31-protected get deployments -o json |
  jq -e --slurpfile b basis.json --slurpfile p prefix.json '
  (.items|length)==2 and all(.items[];
   if .metadata.name=="target" then .metadata.uid==($b[0].deployments[]|select(.name=="target")|.uid)
     and .spec.template==$b[0].template
   else .metadata.name=="target-b" and .metadata.uid==$p[0].inventory.workload_uid
     and .spec==$p[0].deployed["target-b"].spec end)' >/dev/null
 k -n trg31-system get cm trg32-pilot-c-02 -o json |
  jq -e --slurpfile b basis.json '{uid:.metadata.uid,rv:.metadata.resourceVersion,data}==$b[0].journal and
  .metadata.deletionTimestamp==null' >/dev/null
 k -n trg31-protected get cm trg31-anchor trg31-decision -o json |
  jq -e --slurpfile b basis.json '([.items[]|{name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name))==$b[0].local' >/dev/null
 k -n trg31-system get cm trg32-pilot-c-09 -o json |
  jq -e --slurpfile p prefix.json '.metadata.uid==$p[0].journal.uid and .metadata.deletionTimestamp==null and
  (.data==$p[0].journal.data or (.data.record|fromjson|.State=="REVOKED"))' >/dev/null
}
tmp=$(mktemp -d)
for pass in server none;do
 scope
 for name in client controller observer source webhook witness;do
  case $name in client|witness) ns=trg31-controls;;*) ns=trg31-system;;esac
  original=$(jq -ce --arg n "$name" --arg ns "$ns" '.[$n]|select(.namespace==$ns and .name==$n)|
   [.patch[]|select(.op=="test" and .path=="/spec").value]|select(length==1)|.[0]|select(.replicas==0)' stage.json)
  actual=$(jq -cSe '.template.spec.nodeSelector["kubernetes.io/hostname"]=""' <<<"$original"|sha256sum|cut -d' ' -f1)
  [[ $actual == "$(jq -er --arg n "$name" '.spec_sha256[$n]' basis.json)" ]]
  live=$(k -n "$ns" get deployment "$name" -o json)
  patch=$(jq -ce --arg n "$name" --arg ns "$ns" --argjson old "$original" --slurpfile p prefix.json --slurpfile st stage.json '
   $p[0].deployed[$n] as $pin|
   select(.metadata.uid==$pin.uid and .metadata.namespace==$ns and .metadata.name==$n and .metadata.deletionTimestamp==null and
    .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-02" and (.metadata.ownerReferences//[]|length)==0 and
    .spec.replicas==0 and (.status.replicas//0)==0)|
   if .spec==$old then [] else
    select(.spec==$pin.spec)|
    [{op:"test",path:"/metadata/uid",value:.metadata.uid},
     {op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
     {op:"test",path:"/spec",value:.spec}]+
    [$st[0][$n].patch[]|select(.op=="test" and (.path|startswith("/spec/template/spec/")))|.op="replace"]+
    [{op:"test",path:"/spec",value:$old}] end' <<<"$live")
  if [[ $patch != '[]' ]];then
   live=$(k -n "$ns" patch deployment "$name" --type=json -p "$patch" --dry-run="$pass" -o json)
  fi
  jq -ce --arg n "$name" --slurpfile p prefix.json --argjson original "$original" '
   select(.spec==$original and .metadata.uid==$p[0].deployed[$n].uid)|
   {name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,generation:.metadata.generation}' <<<"$live" > "$tmp/$name.json"
 done
done
scope
jq -sce --arg sha "$PREFIX_A_SHA256" 'select(length==6)|{scope:"trg32-pilot-c-09",prefix_sha256:$sha,restored:sort_by(.name)}' "$tmp"/*.json
