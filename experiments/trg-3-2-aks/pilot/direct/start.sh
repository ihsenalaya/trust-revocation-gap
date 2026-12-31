#!/bin/bash
# One C pilot activation, following the authenticated 20-services stage only.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=settings.json;inv=inventory.json
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
for f in settings.json inventory.json agent-template.json 30-guard.json 50-control.json 60-witness.json attach.sh;do [[ -f $f && ! -L $f ]];done
k(){ kubectl --request-timeout=24s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
stage=scope
work=$(mktemp -d)
exec 3>&1
record(){
 local rc=$?
 trap - EXIT
 set +e
 jq -nc --arg run "$run" --arg stage "$stage" --argjson rc "$rc" '{run:$run,stage:$stage,exit:$rc}' > "$work/status.json"
 tar cf - -C "$work" .|base64 -w0 >&3
 echo >&3
 exit "$rc"
}
trap record EXIT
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
jq -e --arg r "$run" --slurpfile c "$cfg" '
 (.items|length)==1 and (.items[0]|.kind=="ValidatingWebhookConfiguration" and .metadata.name=="trg31-guard" and
 .metadata.labels["trg32.io/pilot"]==$r and (.webhooks|length)==1 and
 (.webhooks[0]|.name=="guard.trg31.io" and .failurePolicy=="Fail" and .sideEffects=="None" and
 .namespaceSelector=={matchLabels:{"kubernetes.io/metadata.name":"trg31-protected"}} and .matchConditions==null and
 .objectSelector==null and .clientConfig.service=={name:"webhook",namespace:"trg31-system",port:443,path:"/validate"} and
 .clientConfig.caBundle==$c[0].webhook_ca and
 .rules==[{apiGroups:[""],apiVersions:["v1"],operations:["CREATE","UPDATE"],resources:["pods","pods/ephemeralcontainers"],scope:"Namespaced"}]))' 30-guard.json >/dev/null
jq -e --arg r "$run" --slurpfile c "$cfg" --slurpfile i "$inv" '
 (.items|length)==1 and (.items[0]|.kind=="Deployment" and .metadata.name=="controller" and
 .metadata.namespace=="trg31-system" and .metadata.labels["trg32.io/pilot"]==$r and .spec.replicas==1 and
 (.spec.template.spec| .serviceAccountName=="controller" and .nodeSelector["kubernetes.io/hostname"]==$i[0].nodes[0] and
 (.containers|length)==1 and .containers[0].image==$c[0].images.controller and
 .containers[0].command==["/operator32"] and
 any(.containers[0].env[];.name=="TRG32_JOURNAL_UID" and .value==$i[0].journal_uid) and
 any(.containers[0].env[];.name=="TRG31_NAMESPACE" and .value=="trg31-protected") and
 any(.containers[0].env[];.name=="TRG31_CILIUM" and .value=="1")))' 50-control.json >/dev/null
k get --raw=/apis/cilium.io/v2|jq -e 'any(.resources[];.name=="ciliumnetworkpolicies" and .namespaced)' >/dev/null
prior=$(k get validatingwebhookconfiguration trg31-guard --ignore-not-found -o name)
if [[ -n ${RESUME_GUARD_UID:-} ]];then
 [[ $RESUME_GUARD_UID =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && -n $prior ]]
else
 [[ -z $prior ]]
fi
[[ -z $(sys get deployment controller --ignore-not-found -o name) ]]
[[ -z $(pro get cm trg31-anchor trg31-decision --ignore-not-found -o name) ]]
pro get pods -o json |jq -e '(.items|length)==0' >/dev/null
sys get cm "$run" -o json|jq -e --slurpfile i "$inv" '.metadata.uid==$i[0].journal_uid and .data=={bootstrap:"trg32/v1"}' >/dev/null
pro get deployment target -o json|jq -ce --slurpfile i "$inv" --arg run "$run" '
 select(.metadata.uid==$i[0].workload_uid and .spec.replicas==0 and .metadata.deletionTimestamp==null and .metadata.labels["trg32.io/pilot"]==$run)' > "$work/target0.json"
for name in source webhook;do
 stage=$name
 kubectl -n trg31-system rollout status "deployment/$name" --timeout=45s >&2
 dep=$(sys get deployment "$name" -o json|jq -er --arg r "$run" '
 select(.metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and .spec.replicas==1)|.metadata.uid')
 sys get pods -l "app.kubernetes.io/name=$name" -o json|jq -ce --slurpfile c "$cfg" --arg n "$name" --arg node "$node" '
  select((.items|length)==1)|.items[0]|select(.metadata.deletionTimestamp==null and
  .spec.nodeName==$node and .spec.containers[0].image==$c[0].images[$n] and (.spec.containers|length)==1 and
  (.metadata.ownerReferences|length)==1 and .metadata.ownerReferences[0].controller==true and
  .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0 and
  (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].images[$n]|split("@")|last))|
  {uid:.metadata.uid,name:.metadata.name,rs:.metadata.ownerReferences[0]}' > "$work/$name.json"
 rs=$(jq -er '.rs|select(.kind=="ReplicaSet")|.name' "$work/$name.json")
 sys get replicaset "$rs" -o json|jq -e --arg d "$dep" --slurpfile p "$work/$name.json" '
 .metadata.uid==$p[0].rs.uid and .metadata.deletionTimestamp==null and
 .metadata.ownerReferences[0].controller==true and .metadata.ownerReferences[0].uid==$d' >/dev/null
 # The command identity needs list on these slices. No webhook RBAC here.
 port=8080
 if [[ $name == webhook ]];then port=8443;fi
 endpoint=no
 for _ in {1..18};do
  slices=$(sys get endpointslices.discovery.k8s.io -l "kubernetes.io/service-name=$name" -o json)
  if jq -ce --argjson port "$port" --slurpfile p "$work/$name.json" '
    [.items[]|. as $s|.endpoints[]|select(.conditions.ready==true)|
        {slice:$s.metadata.uid,pod:.targetRef.uid,ports:[$s.ports[]|select(.protocol=="TCP")|.port]}]|
    select(length>0 and all(.[];.pod==$p[0].uid and .ports==[$port] and (.slice|length)>0))' \
        <<<"$slices" > "$work/$name.endpoints.json";then endpoint=yes;break;fi
  sleep .5
 done
 [[ $endpoint == yes ]] || { echo "EndpointSlice $name unavailable or ambiguous" >&2;exit 3; }
done
stage=guard
if [[ -z ${RESUME_GUARD_UID:-} ]];then
 k create -f 30-guard.json -o name >&2
fi
read_guard(){
 local expected=$1
 k get namespace trg31-protected -o json|jq -e --slurpfile i "$inv" --arg r "$run" '
  .metadata.uid==$i[0].namespace_uid and .metadata.deletionTimestamp==null and .status.phase=="Active" and
  (.metadata.labels|.["kubernetes.io/metadata.name"]=="trg31-protected" and .["trg32.io/pilot"]==$r and
  .["kubernetes.azure.com/managedby"]!="aks" and .["control-plane"]!="true")' >/dev/null
 k get validatingwebhookconfiguration trg31-guard -o json|jq -ce --slurpfile plan 30-guard.json --arg r "$run" --arg uid "$expected" '
  $plan[0].items[0].webhooks[0] as $w |
  ($w.namespaceSelector+{matchExpressions:[
    {key:"kubernetes.azure.com/managedby",operator:"NotIn",values:["aks"]},
    {key:"control-plane",operator:"NotIn",values:["true"]}]}) as $aks |
  select(.metadata.name=="trg31-guard" and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and
  (.metadata.uid|test("^[0-9a-f-]{36}$")) and ($uid=="" or .metadata.uid==$uid) and
  (.metadata.resourceVersion|length)>0 and (.webhooks|length)==1 and
  (.webhooks[0]|.name==$w.name and .failurePolicy=="Fail" and .rules==$w.rules and .sideEffects=="None" and
   .clientConfig==$w.clientConfig and .matchConditions==null and (.objectSelector==null or .objectSelector=={}) and
   .admissionReviewVersions==$w.admissionReviewVersions and
   (.namespaceSelector==$aks or ($uid=="" and .namespaceSelector==$w.namespaceSelector))))|
  {name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,selector:.webhooks[0].namespaceSelector}'
}
read_guard "${RESUME_GUARD_UID:-}" > "$work/guard.json"
same_guard(){
 local live
 live=$(read_guard "${RESUME_GUARD_UID:-}")
 jq -e --argjson actual "$live" '.==$actual' "$work/guard.json" >/dev/null
}

# Harmless API dry-run, no owner. Demand a rejection actually attributable to our webhook.
challenge=$(jq -c '.spec.template|.apiVersion="v1"|.kind="Pod"|.metadata.name="trg32-unowned"|.metadata.namespace="trg31-protected"' "$work/target0.json")
verified=no
for _ in {1..10};do
 if pro create --dry-run=server -f - -o name <<<"$challenge" >"$work/challenge.log" 2>&1;then sleep .4;continue;fi
 error=$(<"$work/challenge.log")
 if [[ $error == *'admission webhook "guard.trg31.io" denied the request: TRG31 owner'* ]];then verified=yes;break;fi
 if [[ $error == *'admission webhook "guard.trg31.io" denied the request:'* ]];then break;fi
 sleep .4
done
[[ $verified == yes ]] || { cat "$work/challenge.log" >&2;exit 3; }
stage="source-grant"
same_guard
source=$(jq -er .name "$work/source.json")
[[ $(sys get pod "$source" -o jsonpath='{.metadata.uid}') == "$(jq -er .uid "$work/source.json")" ]]
sys exec "$source" -c source -- /admission32 issue trusted >&2
stage=controller
sys create -f 50-control.json -o name >&2
kubectl -n trg31-system rollout status deployment/controller --timeout=40s >&2
state=waiting
for _ in {1..32};do
 channel=$(pro get cm trg31-decision -o json --ignore-not-found)
 if [[ -z $channel ]] || ! jq -e '.data.state=="TRUSTED" and .data.operational=="applied"' <<<"$channel" >/dev/null;then sleep .25;continue;fi
 auth=$(sys get cm "$run" -o json)
 anchor=$(pro get cm trg31-anchor -o json)
 if jq -e --argjson d "$channel" --argjson a "$anchor" --slurpfile i "$inv" --slurpfile c "$cfg" '
  .metadata.uid==$i[0].journal_uid and .data.record==$a.data.record and (.data.signature|length)==88 and
  (.data.record|fromjson|.State=="TRUSTED" and (.Generation|tostring)==$d.data.generation and
    .Binding.AssessmentUID==$i[0].assessment_uid and .Binding.WorkloadUID==$i[0].workload_uid and .Binding.Image==$c[0].images.probe)
  and $d.data.backend=="C" and $d.data.image==$c[0].images.probe' <<<"$auth" >/dev/null &&
  pro get artifacttrustassessments.trust.trustgap.io assessment -o json | jq -e --slurpfile i "$inv" '
    .metadata.uid==$i[0].assessment_uid and .status.trustState=="TRUSTED" and .metadata.generation==.status.observedGeneration and
    any(.status.conditions[];.type=="TRG31Applied" and .status=="True")' >/dev/null;then
  echo "$auth" > "$work/commit.json";echo "$channel" > "$work/channel.json"
  state=trusted;break
 fi
 sleep .2
done
[[ $state == trusted ]] || exit 3
stage=activate
scope
same_guard
patch=$(pro get deployment target -o json|jq -ce --slurpfile i "$inv" '
 select(.metadata.uid==$i[0].workload_uid and .spec.replicas==0 and .metadata.deletionTimestamp==null)|
 [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
  {op:"test",path:"/spec/replicas",value:0},{op:"replace",path:"/spec/replicas",value:1}]')
pro patch deployment target --type=json -p "$patch" -o name >&2
stage=attach
bash attach.sh settings.json inventory.json agent-template.json create > "$work/agent-created.jsonl"
stage="wait"
kubectl -n trg31-system wait --for=condition=Ready "pod/$run-agent" "pod/$run-retire" --timeout=30s >&2
kubectl -n trg31-protected rollout status deployment/target --timeout=35s >&2
pro get pods -l trg31.io/target=target -o json|jq -ce --slurpfile owners "$work/agent-created.jsonl" --slurpfile c "$cfg" '
 select((.items|length)==1)|.items[0]|
 select(.metadata.uid==$owners[0].target_uid and .metadata.uid==$owners[1].target_uid and .metadata.deletionTimestamp==null and
 .status.initContainerStatuses[0].state.terminated.exitCode==0 and .status.initContainerStatuses[0].restartCount==0 and
 .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].images.probe|split("@")|last))|
 {name:.metadata.name,uid:.metadata.uid,node:.spec.nodeName,cid:.status.containerStatuses[0].containerID}' > "$work/target.json"
stage=witness
jq -e --arg run "$run" --slurpfile c "$cfg" '
 (.items|length)==3 and all(.items[];
 .kind=="Deployment" and .metadata.labels["trg32.io/pilot"]==$run and
 .metadata.namespace==(if .metadata.name=="observer" then "trg31-system" else "trg31-controls" end) and
 .spec.template.spec.containers[0].image==$c[0].images.probe and
 .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$c[0].nodes[0])' 60-witness.json >/dev/null
k create -f 60-witness.json -o name >&2
stage=activated
