#!/bin/bash
set -euo pipefail
set +x
umask 077
export LC_ALL=C
action=$1
ns=trg31-hc-u
k(){ kubectl --request-timeout=8s "$@"; }
id(){ [[ $1 =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]; }
for x in "$KUBE_SYSTEM_UID" "$NS_UID" "$NODE_UID" "$BOOT_ID";do id "$x";done
[[ $CASE_SHA256 =~ ^[a-f0-9]{64}$ && $(sha256sum case.json|awk '{print $1}') == "$CASE_SHA256" ]]
pod=$(jq -er .metadata.name case.json)
node=$(jq -er '.spec.nodeSelector["kubernetes.io/hostname"]' case.json)
[[ $pod =~ ^trg32-r-[a-z][a-z0-9]{2,12}-(old|new)[01]$ && $node =~ ^aks-[0-9a-z-]+$ ]]
scope(){
 [[ $(k get ns kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 [[ $(k get ns "$ns" -o jsonpath='{.metadata.uid}') == "$NS_UID" ]]
 k get node "$node" -o json |jq -e --arg b "$BOOT_ID" --arg n "$NODE_UID" --arg h "$node" '
  .metadata.uid==$n and .metadata.deletionTimestamp==null and .status.nodeInfo.bootID==$b and
  .metadata.labels["kubernetes.io/hostname"]==$h and .status.nodeInfo.operatingSystem=="linux" and
  .status.nodeInfo.architecture=="amd64" and .spec.unschedulable!=true and any(.status.conditions[];.type=="Ready" and .status=="True")' >/dev/null
}
verify(){
 jq -e --slurpfile exp case.json --arg name "$pod" --arg ns "$ns" '
  $exp[0] as $e|.spec as $s|$s.containers[0] as $c|$e.spec.containers[0] as $t|
  .apiVersion=="v1" and .kind=="Pod" and .metadata.namespace==$ns and .metadata.name==$name and
  .metadata.deletionTimestamp==null and (.metadata.ownerReferences|length)==0 and
  .metadata.labels["trg32.io/recovery"]==$e.metadata.labels["trg32.io/recovery"] and
  .metadata.labels["trg32.io/cell"]==$e.metadata.labels["trg32.io/cell"] and .metadata.labels["trg.campaign/id"]==null and
  $s.nodeSelector==$e.spec.nodeSelector and $s.serviceAccountName=="workload" and
  $s.automountServiceAccountToken==false and $s.enableServiceLinks==false and $s.restartPolicy=="Never" and
  $s.activeDeadlineSeconds==110 and $s.hostNetwork!=true and $s.hostPID!=true and $s.hostIPC!=true and
  ($s.containers|length)==1 and ($s.initContainers|length)==0 and ($s.ephemeralContainers|length)==0 and
  ($s.volumes|length)==0 and ($c.volumeMounts|length)==0 and ($c.ports|length)==0 and
  $s.securityContext.runAsUser==10001 and $s.securityContext.runAsGroup==10001 and $s.securityContext.runAsNonRoot==true and
  $s.securityContext.seccompProfile.type=="RuntimeDefault" and $c.securityContext==$t.securityContext and
  $c.name=="loop" and $c.image==$t.image and $c.command==$t.command and ($c.args|length)==0 and
  ($c.envFrom|length)==0 and $c.env==$t.env and $c.lifecycle==null and $c.livenessProbe==null and $c.readinessProbe==null' >/dev/null
}
live(){
 obj=$(k -n "$ns" get pod "$pod" -o json)
 verify <<<"$obj"
 [[ $(jq -er .metadata.uid <<<"$obj") == "$POD_UID" ]]
}
scope
verify < case.json
case "$action" in
 dry|start)
   k -n "$ns" create --dry-run=server -f case.json -o json|verify
   if [[ $action == dry ]];then printf '{"dry":true}\n';exit 0;fi
   obj=$(k -n "$ns" create -f case.json -o json)
   verify <<<"$obj"
   jq -c '{uid:.metadata.uid,rv:.metadata.resourceVersion}' <<<"$obj"
   ;;
 fetch)
   id "$POD_UID"
   end=$((SECONDS+130))
   while true;do
     live
     phase=$(jq -er .status.phase <<<"$obj")
     if [[ $phase == Succeeded || $phase == Failed ]];then break;fi
     ((SECONDS < end)) || { echo "POD_PENDING" >&2;exit 4; }
     sleep 2
   done
   payload=$(k -n "$ns" logs "$pod" -c loop)
   live
   scope
   jq -nc --argjson o "$obj" --arg payload "$payload" --arg pin "$CASE_SHA256" --arg node "$NODE_UID" --arg boot "$BOOT_ID" --arg ns "$NS_UID" --arg cluster "$KUBE_SYSTEM_UID" '
     {pod:$o,stdout:$payload,case_sha256:$pin,node_uid:$node,boot:$boot,namespace_uid:$ns,cluster_uid:$cluster}'
   ;;
 release)
   id "$POD_UID"
   [[ $RELEASE_SHA256 =~ ^[a-f0-9]{64}$ && $(sha256sum release.json|awk '{print $1}') == "$RELEASE_SHA256" ]]
   live
   jq -e --slurpfile rec release.json --arg pin "$CASE_SHA256" --arg node "$NODE_UID" --arg boot "$BOOT_ID" --arg ns "$NS_UID" --arg cluster "$KUBE_SYSTEM_UID" '
    $rec[0] as $r|$r.copies==2 and ($r.archive_sha256|test("^[0-9a-f]{64}$")) and
    $r.node_uid==$node and $r.namespace_uid==$ns and $r.cluster_uid==$cluster and $r.boot==$boot and
    $r.case_sha256==$pin and $r.uid==.metadata.uid and $r.rv==.metadata.resourceVersion and
    $r.cid==.status.containerStatuses[0].containerID and $r.name==.metadata.name and
    (.status.phase=="Succeeded" or .status.phase=="Failed")' <<<"$obj" >/dev/null
   jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}' <<<"$obj" |
      k delete --raw="/api/v1/namespaces/$ns/pods/$pod" -f - >/dev/null
   for ((i=0;i<15;i++)); do
      x=$(k -n "$ns" get pod "$pod" --ignore-not-found -o name)
      if [[ -z $x ]];then printf '{"removed":true}\n';exit 0;fi
      sleep 1
   done
   exit 4
   ;;
 *) exit 64;;
esac
