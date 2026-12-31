#!/bin/bash
# Called only from the extracted, independently re-read private bundle.
set -euo pipefail
umask 077
run=$1
[[ $run =~ ^trg32-link-[au]-[0-9][0-9]$ && -d $run && ! -L $run ]]
digest=$(sha256sum "$run/SHA256SUMS"|cut -d' ' -f1)
[[ $digest == "$COPY_A_SHA256" && $digest == "$COPY_B_SHA256" ]]
(cd "$run" && sha256sum --quiet -c SHA256SUMS)
cfg=$run/render.json
ns=$(jq -er .ns "$cfg")
sys=$(jq -er .sys "$cfg")
[[ $ns =~ ^trg31-hc-[au]$ && $sys =~ ^trg31-hc-[au]$ && $sys != "$ns" && $run == "trg32-link-${ns: -1}-"* ]]
jq -e --arg run "$run" '.run==$run and .target==($run+"-target") and .ata==($run+"-ata")' "$cfg" >/dev/null
node=$(jq -er .node "$cfg")
k(){ kubectl --request-timeout=8s "$@"; }
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
[[ $(k get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$NS_UID" ]]
[[ $(k get namespace "$sys" -o jsonpath='{.metadata.uid}') == "$JOURNAL_NS_UID" ]]
jq -e --arg c "$KUBE_SYSTEM_UID" --arg s "$JOURNAL_NS_UID" --arg n "$NS_UID" --arg u "$NODE_UID" --arg b "$BOOT_ID" '
 .scope==true and .cluster==$c and .journal_namespace==$s and .namespace==$n and .node==$u and .boot==$b' "$run/status.json" >/dev/null
k get node "$node" -o json|jq -e --arg u "$NODE_UID" --arg b "$BOOT_ID" '.metadata.uid==$u and .status.nodeInfo.bootID==$b' >/dev/null
uidof(){
 jq -ser --arg s "$1" --arg k "$2" --arg n "$3" '[.[]|select(.ns==$s and .kind==$k and .name==$n)]|
 if length==0 then "" elif length==1 then .[0].uid else error("duplicate") end' "$run/created.jsonl"
}
retire(){
 local area=$1 space=$2 res=$3 name=$4 id=$5 current url rv
 [[ -n $id ]] || return 0
 [[ $id =~ ^[0-9a-f-]{36}$ && $name =~ ^[a-z0-9-]+$ && ( $space == "$ns" || $space == "$sys" ) ]]
 url="$area/namespaces/$space/$res/$name"
 current=$(k -n "$space" get "$res" "$name" --ignore-not-found -o json)
 [[ -n $current ]] || return 0
 if [[ $name == trg31-anchor || $name == trg31-decision ]];then
   jq -e --arg run "$run" --arg aa "$au" --arg dd "$du" '
    .metadata.labels=={"trg31.io/target":($run+"-target"),"trg31.io/assessment":$aa,
    "trg31.io/workload":$dd,"trg31.io/manager":"controller31"}' <<<"$current" >/dev/null
 else
   jq -e --arg r "$run" '.metadata.labels["trg32.io/link"]==$r' <<<"$current" >/dev/null
 fi
 rv=$(jq -er --arg u "$id" --arg ns "$space" --arg n "$name" '
  select(.metadata.uid==$u and .metadata.namespace==$ns and .metadata.name==$n and .metadata.deletionTimestamp==null and
  (.metadata.ownerReferences//[]|length)==0)|.metadata.resourceVersion|select(length>0)' <<<"$current")
 jq -nc --arg uid "$id" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",propagationPolicy:"Foreground",preconditions:{uid:$uid,resourceVersion:$rv}}' |
  k delete --raw="$url" -f - >/dev/null
 for _ in {1..35};do
   current=$(k -n "$space" get "$res" "$name" --ignore-not-found -o name)
   if [[ -z $current ]];then echo "retired $name $res";return;fi
   sleep 1
 done
 return 3
}
du=$(uidof "$ns" Deployment "$run-target")
au=$(uidof "$ns" ArtifactTrustAssessment "$run-ata")
# First stop the only writer. A retained denial must never be relaxed while the target is present.
for role in control source;do
 id=$(uidof "$sys" Pod "$run-$role")
 retire /api/v1 "$sys" pods "$run-$role" "$id"
done
retire /apis/apps/v1 "$ns" deployments "$run-target" "$du"
k -n "$ns" get pods -l "trg31.io/target=$run-target" -o json|jq -e '(.items|length)==0' >/dev/null
for role in client witness;do
 id=$(uidof "$ns" Pod "$run-$role")
 retire /api/v1 "$ns" pods "$run-$role" "$id"
done
if [[ -n $au ]];then
 # The only permissible dependent of this assessment is its own quarantine policy.
 np=$(k -n "$ns" get networkpolicies "trustgap-quarantine-$run-target" --ignore-not-found -o json)
 if [[ -n $np ]];then
   jq -e --arg a "$au" --arg r "$run" '
   (.metadata.ownerReferences|length)==1 and .metadata.ownerReferences[0].uid==$a and
   .spec.podSelector.matchLabels=={"trg31.io/target":($r+"-target")}' <<<"$np" >/dev/null
 fi
 retire /apis/trust.trustgap.io/v1alpha1 "$ns" artifacttrustassessments "$run-ata" "$au"
fi
for role in control source;do
 id=$(uidof "$sys" Secret "$run-$role")
 retire /api/v1 "$sys" secrets "$run-$role" "$id"
done
for space in "$ns" "$sys";do
 for kind in RoleBinding Role;do
  id=$(uidof "$space" "$kind" "$run-control")
  retire /apis/rbac.authorization.k8s.io/v1 "$space" "${kind,,}s" "$run-control" "$id"
 done
 id=$(uidof "$space" ConfigMap "$run-scope")
 retire /api/v1 "$space" configmaps "$run-scope" "$id"
done
id=$(uidof "$sys" ServiceAccount "$run-control")
retire /api/v1 "$sys" serviceaccounts "$run-control" "$id"
id=$(uidof "$ns" ConfigMap trustgap-controlled-evidence)
retire /api/v1 "$ns" configmaps trustgap-controlled-evidence "$id"
if [[ -s $run/open.json ]];then
 id=$(jq -er .channelUID "$run/open.json")
 retire /api/v1 "$ns" configmaps trg31-decision "$id"
 id=$(jq -er .AnchorUID "$run/open.json")
 retire /api/v1 "$ns" configmaps trg31-anchor "$id"
fi
pending=$(k -n "$ns" get cm trg31-anchor trg31-decision trustgap-controlled-evidence --ignore-not-found -o name)
[[ -z $pending ]] || { echo "Retained unverified ConfigMaps, require reconciliation" >&2;exit 3; }
echo "Preserved signed journal $sys/$run"
