#!/bin/bash
# Between arms only. Verify the archived prior arm and withdrawal reversal first.
# Never patch or recreate the code ConfigMap, the controller, roles, or old keys.
set -euo pipefail
set +x
umask 077
die(){ echo "REFUSED $1" >&2;exit 3; }
for tool in jq kubectl sha256sum awk date;do command -v "$tool" >/dev/null || die "$tool";done
[[ $# == 5 ]] || die usage
doc=$1
root=$2
uid=$4
prev=$5
ns=trg32-nv
name=nv32-bridge
for id in "$root" "$uid" "$prev" "${NS_UID:-}" "${JOURNAL_NS_UID:-}";do
 [[ $id =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || die uid
done
[[ $(sha256sum "$doc" |awk '{print $1}') == "$3" ]] || die digest
run=$(jq -er '.base.items[0].metadata.labels["trg31.io/nv-install"]|select(test("^nv32-[a-z0-9]{8}$"))' "$doc")
jq -e --arg r "$run" --arg u "$uid" '
 .base.kind=="List" and (.base.items|length)==2 and (.bootstrap|type=="string" and length>0) and
 all(.base.items[];.metadata.namespace=="trg32-nv" and .metadata.name=="nv32-bridge" and
  .metadata.labels["trg31.io/nv-install"]==$r and .metadata.annotations["trg31.io/nv-namespace-uid"]==$u)
 and .base.items[0].kind=="ConfigMap" and .base.items[0].immutable==true and
 .base.items[1].kind=="Pod" and (.base.items[1].spec |
   .activeDeadlineSeconds==3500 and .automountServiceAccountToken==false and .restartPolicy=="Never" and
   (.initContainers|length)==1 and (.containers|length)==1 and
   .initContainers[0].name=="bootstrap" and .containers[0].name=="bridge" and
   .containers[0].command==["python3","-I","-B","/program/relay.py","hold"] and
   .initContainers[0].image==.containers[0].image and
   (.containers[0].image|endswith("/trg/p1432@sha256:6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd")) and
   all(.containers[0].volumeMounts[];.name!="admin"))' "$doc" >/dev/null || die shape
k(){ kubectl --request-timeout=12s -n "$ns" "$@"; }
scope(){
 kubectl --request-timeout=12s get namespace kube-system trg31-hc-a trg31-hc-u "$ns" -o json |
 jq -e --arg root "$root" --arg a "$NS_UID" --arg b "$JOURNAL_NS_UID" --arg u "$uid" --arg r "$run" '
   (.items|length)==4 and all(.items[];.metadata.deletionTimestamp==null) and
   ([.items[].metadata|{key:.name,value:.uid}]|from_entries)==
     {"kube-system":$root,"trg31-hc-a":$a,"trg31-hc-u":$b,"trg32-nv":$u} and
   any(.items[];.metadata.name=="trg32-nv" and .metadata.labels["trg31.io/nv-install"]==$r)' >/dev/null || die namespace
}
vacant(){
 local space active
 for space in trg31-hc-a trg31-hc-u;do
  kubectl --request-timeout=12s -n "$space" get pods -o json |jq -e '
    all(.items[];.metadata.labels["trg32.io/link"]==null and .metadata.labels["trg31.io/target"]!="target" and
     ((.metadata.name|test("^nv32h-|^target-"))|not))' >/dev/null || die active_pod
 done
 active=$(kubectl --request-timeout=12s -n trg31-hc-a get deployment/target artifacttrustassessments.trust.trustgap.io/assessment \
   configmap/trg31-decision configmap/trg31-anchor configmap/trustgap-controlled-evidence --ignore-not-found=true -o name) || die read
 [[ -z $active ]] || die active_target
}
inventory(){
 k get deployment/neuvector-controller-pod daemonset/neuvector-enforcer-pod configmap/nv32-api-ca configmap/nv32-bridge -o json |
 jq -ceS --arg r "$run" --arg uid "$uid" --slurpfile ref "$doc" '
   select((.items|length)==4 and all(.items[];.metadata.namespace=="trg32-nv" and
     .metadata.deletionTimestamp==null and .metadata.labels["trg31.io/nv-install"]==$r and
     .metadata.annotations["trg31.io/nv-namespace-uid"]==$uid and
     (.metadata.ownerReferences//[]|length)==0 and (.metadata.uid|test("^[0-9a-f-]{36}$"))) and
   any(.items[];.kind=="Deployment" and .status.observedGeneration==.metadata.generation and
     .status.readyReplicas==1 and .status.updatedReplicas==1) and
   any(.items[];.kind=="DaemonSet" and .status.observedGeneration==.metadata.generation and
     .status.numberReady==2 and .status.updatedNumberScheduled==2 and .status.desiredNumberScheduled==2 and
     .status.numberMisscheduled==0) and
   any(.items[];.kind=="ConfigMap" and .metadata.name=="nv32-api-ca" and .immutable==true and
     (.binaryData["ca.crt"]|@base64d|startswith("-----BEGIN CERTIFICATE-----"))) and
   any(.items[];.kind=="ConfigMap" and .metadata.name=="nv32-bridge" and .immutable==true and
     (.binaryData//{})=={} and .data==$ref[0].base.items[0].data)) |
   [.items[].metadata|{key:.name,value:.uid}]|from_entries'
}
scope
vacant
pin=$(inventory) || die initial_inventory
old=$(k get pod "$name" -o json)
previous=$(jq -er --arg u "$prev" --arg n "$uid" --arg r "$run" --slurpfile ref "$doc" '
  $ref[0].base.items[1] as $base |
  select(.metadata.uid==$u and .metadata.name=="nv32-bridge" and .metadata.namespace=="trg32-nv" and
   .metadata.labels["trg31.io/nv-install"]==$r and .metadata.annotations["trg31.io/nv-namespace-uid"]==$n and
   .metadata.annotations["trg31.io/code"]==$base.metadata.annotations["trg31.io/code"] and
   .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0 and
   (.metadata.finalizers//[]|length)==0 and (.metadata.resourceVersion|test("^[a-zA-Z0-9._-]+$")) and
   .spec.automountServiceAccountToken==false and .spec.activeDeadlineSeconds==3500 and
   .spec.nodeName==$base.spec.nodeSelector["kubernetes.io/hostname"] and
   (.spec.initContainers|length)==1 and (.spec.containers|length)==1 and
   .spec.containers[0].image==$base.spec.containers[0].image and .spec.initContainers[0].image==$base.spec.initContainers[0].image and
   .spec.containers[0].command==$base.spec.containers[0].command and
   (.spec.initContainers[0].command==$base.spec.initContainers[0].command or
    .spec.initContainers[0].command==["python3","-I","-B","-c",$ref[0].bootstrap]) and
   .status.phase=="Failed" and .status.reason=="DeadlineExceeded" and
   .status.initContainerStatuses[0].state.terminated.exitCode==0 and
   .status.containerStatuses[0].state.terminated!=null and .status.containerStatuses[0].restartCount==0) |
  if .spec.initContainers[0].command==$base.spec.initContainers[0].command then $r+"-bridge"
  else (.spec.initContainers[0].env|map(select(.name=="NV_PREV_UID"))|select(length==1)|.[0].value|
    select(test("^[a-f0-9-]{36}$"))) as $p | $r+"-bridge-"+$p[:8] end' <<<"$old") || die previous
expiry=$(k logs "$name" -c bootstrap |jq -Res '
  [split("\n")[]|select(startswith("{"))|fromjson] |select(length==1)|.[0] |
  select(.stage=="domain_role_verified" and .domain=="trg31-hc-a" and .global_role==false and
   .transport=="TLS" and .ttl_hours==1 and .write_checked==false) | .expires |select(type=="number" and .==floor)') || die receipt
[[ $expiry =~ ^[0-9]{10}$ ]] && (( $(date +%s)>=expiry+5 )) || die not_expired
new=$(jq -ce --arg k "$previous" --arg e "$expiry" --arg prev "$prev" '
  .bootstrap as $script|.base.items[1] |
  .spec.initContainers[0].command=["python3","-I","-B","-c",$script] |
  .spec.initContainers[0].env+=[{name:"NV_PREV_KEY",value:$k},{name:"NV_PREV_EXPIRY",value:$e},{name:"NV_PREV_UID",value:$prev}]' "$doc")
jq -ce '.metadata.name="nv32-bridge-preview"' <<<"$new" |k create --dry-run=server -f - -o name >/dev/null || die preview
scope
vacant
[[ $(inventory) == "$pin" ]] || die inventory_changed
jq -ce '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}' <<<"$old" |
 k delete --raw="/api/v1/namespaces/$ns/pods/$name" -f - >/dev/null || die delete
kubectl -n "$ns" wait --for=delete "pod/$name" --timeout=45s >/dev/null
scope
vacant
[[ $(inventory) == "$pin" ]] || die inventory_changed
fresh=$(k create -f - -o json <<<"$new"|jq -er --arg old "$prev" '
 select(.metadata.name=="nv32-bridge" and .metadata.uid!=$old and .metadata.namespace=="trg32-nv") |
 .metadata.uid|select(test("^[a-f0-9-]{36}$"))') || die create
kubectl -n "$ns" wait --for=condition=Ready "pod/$name" --timeout=45s >/dev/null || die not_ready
scope
[[ $(inventory) == "$pin" ]] || die inventory_changed
k get pod "$name" -o json |jq -e --arg u "$fresh" --argjson p "$new" '
 .metadata.uid==$u and .metadata.deletionTimestamp==null and .status.phase=="Running" and
 .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0 and
 .spec.containers[0].image==$p.spec.containers[0].image and .spec.automountServiceAccountToken==false and
 all(.spec.containers[0].volumeMounts[];.name!="admin")' >/dev/null || die new_identity
k logs "$name" -c bootstrap |jq -ce '
 select(.stage=="domain_role_verified" and .refreshed==true and .global_role==false and
 .domain=="trg31-hc-a" and .transport=="TLS" and .ttl_hours==1 and (.expires|type)=="number") |
 {stage,refreshed,global_role,domain,transport,ttl_hours,expires}' || die new_receipt
echo "BRIDGE_UID $fresh"
