#!/bin/bash
# Only reverse the six scalar technical template patches after a clean stand-down.
# No object deletion, no scale, no update to either target or to any signed decision.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
for f in prefix.json end.json basis.json;do [[ -s $f && ! -L $f ]];done
[[ $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ && $PREFIX_A_SHA256 =~ ^[0-9a-f]{64}$ && $PREFIX_A_SHA256 == "$PREFIX_B_SHA256" ]]
[[ $(sha256sum prefix.json) == "$PREFIX_A_SHA256  prefix.json" ]]
[[ $(sha256sum basis.json) == "$BASIS_SHA256  basis.json" && $(sha256sum end.json) == "$END_SHA256  end.json" ]]
jq -e --arg c "$KUBE_SYSTEM_UID" --slurpfile b basis.json --slurpfile e end.json '
 .kind=="prefix-32-quiesced-v1" and .inventory.cluster_uid==$c and .run==$b[0].own.scope and
 .inventory.journal_uid==$e[0].uid and ($e[0].data.record|fromjson|.State=="REVOKED") and
 (.deployed|length)==7' prefix.json >/dev/null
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
  jq -e --slurpfile b basis.json '
  (.items|length)==2 and all(.items[];
   $b[0].base[.metadata.name] as $v |.metadata.uid==$v.uid and .metadata.labels["trg32.io/pilot"]==$v.owner and
   (.spec==$v.spec or ($v.spec==null and .spec.template==$v.template)))' >/dev/null
 for side in own sibling; do
  name=$(jq -er --arg s "$side" '.[$s].scope' basis.json)
  k -n trg31-system get cm "$name" -o json |
   jq -e --arg s "$side" --slurpfile b basis.json --slurpfile e end.json '
    {uid:.metadata.uid,rv:.metadata.resourceVersion,data}==(if $s=="own" then $e[0] else $b[0].sibling.journal end) and
    .metadata.deletionTimestamp==null' >/dev/null
 done
}
tmp=$(mktemp -d)
for pass in server none;do
 scope
 for name in client controller observer source webhook witness;do
  case $name in client|witness) space=trg31-controls;;*) space=trg31-system;;esac
  live=$(k -n "$space" get deployment "$name" -o json)
  patch=$(jq -ce --arg n "$name" --arg ns "$space" --slurpfile p prefix.json --slurpfile b basis.json '
   $p[0].deployed[$n] as $new|$b[0].base[$n] as $old|
   select(.metadata.uid==$new.uid and $new.uid==$old.uid and $ns==$new.ns and .metadata.deletionTimestamp==null and
      .metadata.labels["trg32.io/pilot"]==$old.owner and (.metadata.ownerReferences//[])==[] and
      .spec.replicas==0 and (.status.replicas//0)==0 )|
   if .spec==$old.spec then [] else select(.spec==$new.spec)|
    [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
     {op:"test",path:"/spec",value:.spec},{op:"replace",path:"/spec/template",value:$old.spec.template},{op:"test",path:"/spec",value:$old.spec}] end' <<<"$live")
  if [[ $patch != '[]' ]];then live=$(k -n "$space" patch deployment "$name" --type=json -p "$patch" --dry-run="$pass" -o json);fi
  jq -ce --arg n "$name" --slurpfile p basis.json '
     select(.metadata.uid==$p[0].base[$n].uid and .metadata.deletionTimestamp==null and
       .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-02" and .spec==$p[0].base[$n].spec)|
     {name:.metadata.name,uid:.metadata.uid,generation:.metadata.generation}' <<<"$live" > "$tmp/$name.json"
 done
done
scope
jq -sce --arg sha "$PREFIX_A_SHA256" 'select(length==6)|{prefix_sha256:$sha,restored:sort_by(.name)}' "$tmp"/*.json
