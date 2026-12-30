#!/bin/bash
# Two short sequential reads of a pre-existing, signed lab ConfigMap.
# stdout is the private receipt. No key, Role or service account is created.
set -euo pipefail
umask 077
bundle=$1
action=$2
ns=trg31-hc-a
[[ $action == dry || $action == execute ]]
run=$(jq -er .run "$bundle")
cm=$(jq -er .journal "$bundle")
pin=$(jq -er .image "$bundle")
[[ $run =~ ^trg32-read-[0-9][0-9]$ && $cm =~ ^p14-v32[a-z0-9-]{2,25}$ ]]
[[ $pin =~ ^trg31[a-z0-9]+\.azurecr\.io/trg/reader@sha256:[a-f0-9]{64}$ ]]
jq -e '.schema=="trg32-reader-pair/v1" and (.readers|length)==2 and
 [.readers[].slot]==["first","second"] and
 (.readers|map(.node)|unique|length)==2 and (.readers|map(.node_uid)|unique|length)==2 and
 (.readers|map(.boot)|unique|length)==2 and
 all(.readers[]; (.node|test("^aks-[a-z0-9-]+$")) and
 (.node_uid|test("^[0-9a-f-]{36}$")) and (.boot|test("^[0-9a-f-]{36}$")))' "$bundle" >/dev/null
k(){ kubectl --request-timeout=8s -n "$ns" "$@"; }
scope(){
 [[ $(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}') == "$(jq -er .cluster "$bundle")" ]]
 [[ $(kubectl get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$(jq -er .ns_uid "$bundle")" ]]
 [[ $(kubectl get namespace trg31-hc-u -o jsonpath='{.metadata.uid}') == "$(jq -er .target_ns_uid "$bundle")" ]]
}
snapshot(){
 local doc
 doc=$(k get configmap "$cm" -o json)
 jq -ce --slurpfile b "$bundle" --arg ns "$ns" '
  $b[0] as $q | select(.metadata.uid==$q.journal_uid and .metadata.resourceVersion==$q.rv and
  .metadata.namespace==$ns and .metadata.name==$q.journal and .metadata.labels["trg32.io/p14"]==$q.journal and
  (.metadata.ownerReferences//[]|length)==0 and .metadata.deletionTimestamp==null and
  .immutable!=true and (.binaryData//{}|length)==0 and .data==$q.final) |
  {uid:.metadata.uid,rv:.metadata.resourceVersion,data:.data}' <<<"$doc"
}
node_ok(){
 kubectl get node "$node" -o json | jq -e --argjson slot "$slot" '
  .metadata.uid==$slot.node_uid and .metadata.name==$slot.node and .status.nodeInfo.bootID==$slot.boot and
  .status.nodeInfo.architecture=="amd64" and .status.nodeInfo.operatingSystem=="linux" and
  any(.status.conditions[];.type=="Ready" and .status=="True") and
  all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
}
verify(){
 jq -e --arg ns "$ns" --arg name "$name" --arg node "$node" --arg run "$run" --arg role "$role" \
  --arg img "$pin" --arg cm "$cm" --argjson slot "$slot" '
  def norm:map(if .valueFrom.fieldRef? then del(.valueFrom.fieldRef.apiVersion) else . end);
  .kind=="Pod" and .apiVersion=="v1" and .metadata.namespace==$ns and .metadata.name==$name and
  .metadata.labels["trg32.io/reader"]==$run and .metadata.labels["trg32.io/slot"]==$role and
  (.metadata.ownerReferences//[]|length)==0 and .metadata.deletionTimestamp==null and
  (.spec|.nodeName==$node and .automountServiceAccountToken==false and .enableServiceLinks==false and
   .activeDeadlineSeconds==60 and .restartPolicy=="Never" and (.serviceAccountName//"default")=="default" and
   ((.hostPID//false) or (.hostNetwork//false) or (.hostIPC//false) or (.shareProcessNamespace//false)|not) and
   (.initContainers//[]|length)==0 and (.ephemeralContainers//[]|length)==0 and (.containers|length)==1 and
   .volumes==[{name:"journal",configMap:{name:$cm,defaultMode:292,optional:false,
              items:[{key:"record",path:"record"},{key:"signature",path:"signature"}]}}] and
   (.containers[0]|.name=="reader" and .image==$img and (.args//[]|length)==0 and (.command//[]|length)==0 and
    .volumeMounts==[{name:"journal",mountPath:"/journal",readOnly:true}] and (.volumeDevices//[]|length)==0 and
    .lifecycle==null and .livenessProbe==null and .readinessProbe==null and .startupProbe==null and
    (.envFrom//[]|length)==0 and (.env|norm)==($slot.pod.spec.containers[0].env|norm) and
    (.securityContext| .runAsUser==10001 and .runAsGroup==10001 and .runAsNonRoot==true and
     .privileged==false and .allowPrivilegeEscalation==false and .readOnlyRootFilesystem==true and
     .seccompProfile.type=="RuntimeDefault" and .capabilities.drop==["ALL"] and (.capabilities.add//[]|length)==0)))' >/dev/null
}
choose(){
 slot=$(jq -c --argjson i "$1" '.readers[$i]' "$bundle")
 role=$(jq -er .slot <<<"$slot")
 node=$(jq -er .node <<<"$slot")
 name="$run-$role"
 body=$(jq -c .pod <<<"$slot")
}
scope
snapshot >/dev/null
for index in 0 1;do
 choose "$index"
 node_ok
 existing=$(k get pod "$name" -o name --ignore-not-found)
 [[ -z $existing ]]
 verify <<<"$body"
 k create --dry-run=server -f - -o json <<<"$body" | verify
done
if [[ $action == dry ]];then echo dry-only; exit;fi
kubectl -n trg-q1 get pods -o json | jq -e 'all(.items[]; (.status.phase=="Succeeded" or .status.phase=="Failed") or all(.spec.volumes[]?; .persistentVolumeClaim.claimName!="q1-evidence"))' >/dev/null
bundle_sha=$(sha256sum "$bundle"|cut -d' ' -f1)
rows='[]'
created='[]'
report(){
 local rc=$?
 trap - EXIT
 jq -cn --arg run "$run" --arg digest "$bundle_sha" --argjson rows "$rows" --argjson created "$created" --argjson rc "$rc" '
  {schema:"trg32-reader-receipt/v1",run:$run,bundle_sha256:$digest,exit:$rc,created:$created,rows:$rows}'
 exit "$rc"
}
trap report EXIT
for index in 0 1;do
 choose "$index"
 scope
 node_ok
 before=$(snapshot)
 p=$(k create -f - -o json <<<"$body")
 uid=$(jq -er .metadata.uid <<<"$p")
 created=$(jq -nc --argjson v "$created" --arg name "$name" --arg uid "$uid" '$v+[{name:$name,uid:$uid}]')
 verify <<<"$p"
 for _ in {1..37};do
  p=$(k get pod "$name" -o json)
  [[ $(jq -er .metadata.uid <<<"$p") == "$uid" ]]
  phase=$(jq -r '.status.phase' <<<"$p")
  if [[ $phase == Succeeded || $phase == Failed ]];then break;fi
  sleep 2
 done
 verify <<<"$p"
 output=$(k logs "$name" -c reader) || output=""
 after=$(snapshot)
 node_ok
 scope
 row=$(jq -nc --argjson p "$p" --argjson a "$before" --argjson b "$after" --arg out "$output" '
  {before:$a,after:$b,uid:$p.metadata.uid,worker:$p.spec.nodeName,name:$p.metadata.name,
   phase:$p.status.phase,restarts:$p.status.containerStatuses[0].restartCount,
   runtime:$p.status.containerStatuses[0].containerID,image:$p.status.containerStatuses[0].imageID,
   started:$p.status.containerStatuses[0].state.terminated.startedAt,
   finished:$p.status.containerStatuses[0].state.terminated.finishedAt,
   exit_code:$p.status.containerStatuses[0].state.terminated.exitCode,
   reading:(try ($out|fromjson) catch {verdict:"INCONCLUSIVE",cause:"unreadable"})}')
 rows=$(jq -nc --argjson v "$rows" --argjson row "$row" '$v+[$row]')
 [[ $phase == Succeeded || $phase == Failed ]]
done
