#!/bin/bash
# Qualification at the leaf cgroup only. Never mounts the host FS.
set -euo pipefail
ns=trg31-hc-a
pod=${1:?trial id}
node=${2:?worker}
registry=${3:?registry}
umask 077
[[ $pod =~ ^trg32-leaf-[ab]-[0-9][0-9]$ && $registry =~ ^[a-z0-9]+\.azurecr\.io$ && $node =~ ^[a-zA-Z0-9.-]+$ ]]
digest=sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc
action=${4:-dry}
elf=e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd
for id in "$KUBE_SYSTEM_UID" "$NS_UID" "$NODE_UID" "$BOOT_ID";do
 [[ $id =~ ^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$ ]]
done
scope(){
 [[ "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" == "$KUBE_SYSTEM_UID" ]] || return 1
 [[ "$(kubectl get namespace "$ns" -o jsonpath='{.metadata.uid}')" == "$NS_UID" ]] || return 1
 kubectl get node "$node" -o json | jq -e --arg uid "$NODE_UID" --arg boot "$BOOT_ID" '
 .metadata.uid==$uid and .status.nodeInfo.bootID==$boot and .status.nodeInfo.architecture=="amd64" and
 .status.nodeInfo.operatingSystem=="linux" and any(.status.conditions[]; .type=="Ready" and .status=="True") and
 all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
}
verify(){
 jq -e --arg name "$pod" --arg ns "$ns" --arg node "$node" --arg img "$registry/trg/leaf@$digest" '
 .metadata.namespace==$ns and .metadata.name==$name and .metadata.labels["trg32.io/test"]==$name and
 (.metadata.ownerReferences//[]|length)==0 and .metadata.deletionTimestamp==null and
 (.spec| .nodeName==$node and .automountServiceAccountToken==false and .enableServiceLinks==false and
 .restartPolicy=="Never" and .activeDeadlineSeconds==60 and (.containers|length)==1 and
 ((.hostPID//false) or (.hostNetwork//false) or (.hostIPC//false) or (.shareProcessNamespace//false)|not) and
 ((.volumes//[])|length)==0 and ((.initContainers//[])|length)==0 and ((.ephemeralContainers//[])|length)==0 and
 (.containers[0]|.name=="leaf" and .image==$img and (.command//[]|length)==0 and (.args//[]|length)==0 and
 (.volumeMounts//[]|length)==0 and (.volumeDevices//[]|length)==0 and .lifecycle==null and
 (.securityContext| .privileged==false and .runAsUser==0 and .allowPrivilegeEscalation==false and
 .readOnlyRootFilesystem==true and .seccompProfile.type=="RuntimeDefault" and .capabilities.drop==["ALL"] and
 ((.capabilities.add//[])|sort)==["BPF","NET_ADMIN"])))' >/dev/null
}
scope
kubectl -n "$ns" get pod "$pod" -o name --ignore-not-found | (! grep .)
if [[ $action == execute ]]; then
 kubectl -n trg-q1 get pods -o json | jq -e 'all(.items[]; (.status.phase=="Succeeded" or .status.phase=="Failed") or all(.spec.volumes[]?; .persistentVolumeClaim.claimName!="q1-evidence"))' >/dev/null
else
 [[ $action == dry ]]
fi
cat > leaf.yaml <<EOF
apiVersion: v1
kind: Pod
metadata:
  namespace: $ns
  name: $pod
  labels:
    trg32.io/test: $pod
spec:
  nodeName: $node
  restartPolicy: Never
  activeDeadlineSeconds: 60
  enableServiceLinks: false
  automountServiceAccountToken: false
  containers:
  - name: leaf
    image: $registry/trg/leaf@$digest
    env:
    - {name: RUN, value: $pod}
    - name: POD_UID
      valueFrom: {fieldRef: {fieldPath: metadata.uid}}
    - name: NS
      valueFrom: {fieldRef: {fieldPath: metadata.namespace}}
    resources:
      requests: {cpu: 20m, memory: 24Mi}
      limits: {cpu: 200m, memory: 64Mi}
    securityContext:
      seccompProfile: {type: RuntimeDefault}
      readOnlyRootFilesystem: true
      runAsUser: 0
      privileged: false
      allowPrivilegeEscalation: false
      capabilities:
        drop: ['ALL']
        add: [BPF, NET_ADMIN]
EOF
kubectl create --dry-run=server -f leaf.yaml -o json | verify
if [[ $action == dry ]]; then echo dry-only; exit; fi
scope
p=$(kubectl create -f leaf.yaml -o json)
uid=$(jq -er .metadata.uid <<<"$p")
verify <<<"$p"
for _ in {1..39}; do
 p=$(kubectl -n "$ns" get pod "$pod" -o json)
 [[ $(jq -er .metadata.uid <<<"$p") == "$uid" ]]
 phase=$(jq -r '.status.phase' <<<"$p")
 if [[ $phase == Succeeded || $phase == Failed ]]; then break; fi
 sleep 2
done
ok=false
if verify <<<"$p" && scope;then ok=true;fi
log_ok=true
log=$(kubectl logs -n "$ns" "$pod" -c leaf) || log_ok=false
jq -nce --argjson p "$p" --argjson ok "$ok" --argjson log_ok "$log_ok" --arg raw "$log" \
 --arg cluster "$KUBE_SYSTEM_UID" --arg ns_uid "$NS_UID" --arg node_uid "$NODE_UID" --arg boot "$BOOT_ID" \
 --arg digest "$digest" --arg elf "$elf" '
 (try ($raw|fromjson) catch null) as $parsed |
 (if $log_ok and ($parsed|type)=="object" then $parsed else
    {observed:false,stage:"unreadable-receipt",raw:$raw} end) as $log |
 ($p|{uid:.metadata.uid,worker:.spec.nodeName,runtime:.status.containerStatuses[0].containerID,
  image:.status.containerStatuses[0].imageID,phase:.status.phase,finished:.status.containerStatuses[0].state.terminated.finishedAt,
  restarts:.status.containerStatuses[0].restartCount,exit_code:.status.containerStatuses[0].state.terminated.exitCode,
  ns:.metadata.namespace,ns_uid:$ns_uid,cluster:$cluster,node_uid:$node_uid,boot:$boot,scope_verified:$ok}) as $id |
 {receipt:$log,identity:$id,qualified:($ok and $log_ok and $log.pod==$id.uid and $log.run==$p.metadata.name and
    $log.observed==true and $log.stage=="attached_self_only" and $log.trg31_ingress==true and $log.trg31_egress==true and
    $log.object_sha256==$elf and ($log.self_cgroup|type)=="number" and $log.self_cgroup>1 and
    $id.phase=="Succeeded" and $id.exit_code==0 and $id.restarts==0 and
    (($id.runtime//"")|test("^containerd://[a-f0-9]{64}$")) and (($id.image//"")|endswith($digest)))}'
