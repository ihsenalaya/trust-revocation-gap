#!/bin/bash
# Single bounded calibration. No RBAC changes, mounts, Services or DaemonSet.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
run=$1; node=$2; registry=$3; action=$4; ns=$5
: "$KUBE_SYSTEM_UID" "$NS_UID" "$NODE_UID" "$BOOT_ID" "$IMAGE_DIGEST" "$LEAF_RECEIPT"
[[ $run =~ ^trg32-gen-[au]-[0-9][0-9]$ && $node =~ ^[a-zA-Z0-9.-]+$ && $registry =~ ^[a-z0-9]+\.azurecr\.io$ ]]
[[ $ns == trg31-hc-a || $ns == trg31-hc-u ]]
[[ $action == recover ]]
[[ $IMAGE_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]
for id in "$KUBE_SYSTEM_UID" "$NS_UID" "$NODE_UID" "$BOOT_ID";do [[ $id =~ ^[0-9a-f-]{36}$ ]];done
leaf_ns_uid=$(kubectl get namespace trg31-hc-a -o jsonpath='{.metadata.uid}')
[[ $leaf_ns_uid =~ ^[0-9a-f-]{36}$ ]]
elf=$(jq -er --arg n "$node" --arg cl "$KUBE_SYSTEM_UID" --arg node_uid "$NODE_UID" --arg boot "$BOOT_ID" --arg leaf_ns_uid "$leaf_ns_uid" '
  select(.qualified==true and .identity.scope_verified==true and .identity.ns=="trg31-hc-a" and
  .identity.ns_uid==$leaf_ns_uid and .identity.cluster==$cl and .identity.node_uid==$node_uid and .identity.boot==$boot and
  .identity.restarts==0 and .identity.exit_code==0 and (.identity.runtime|test("^containerd://[a-f0-9]{64}$")) and
  .identity.worker==$n and .identity.phase=="Succeeded" and .identity.uid==.receipt.pod and
  (.identity.image|endswith("sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc")) and
  .receipt.stage=="attached_self_only" and .receipt.observed==true and
  .receipt.trg31_ingress==true and .receipt.trg31_egress==true and .receipt.self_cgroup>1)
  | .receipt.object_sha256' "$LEAF_RECEIPT")
[[ $elf == e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd ]]
image="$registry/trg/traffic@$IMAGE_DIGEST"
k(){ kubectl --request-timeout=8s -n "$ns" "$@"; }
scope(){
 [[ "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" == "$KUBE_SYSTEM_UID" ]] || return 1
 [[ "$(kubectl get namespace "$ns" -o jsonpath='{.metadata.uid}')" == "$NS_UID" ]] || return 1
 [[ "$(kubectl get namespace trg31-hc-a -o jsonpath='{.metadata.uid}')" == "$leaf_ns_uid" ]] || return 1
 kubectl get node "$node" -o json | jq -e --arg uid "$NODE_UID" --arg boot "$BOOT_ID" '
 .metadata.uid==$uid and .status.nodeInfo.bootID==$boot and .status.nodeInfo.architecture=="amd64" and
 .status.nodeInfo.operatingSystem=="linux" and any(.status.conditions[];.type=="Ready" and .status=="True") and
 all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
}
scope
if [[ $action == execute ]];then
 kubectl -n trg-q1 get pods -o json | jq -e 'all(.items[]; (.status.phase=="Succeeded" or .status.phase=="Failed") or all(.spec.volumes[]?; .persistentVolumeClaim.claimName!="q1-evidence"))' >/dev/null
fi
verify(){
 jq -e --arg role "$1" --arg run "$run" --arg ns "$ns" --arg node "$node" --arg image "$image" '
 .metadata.namespace==$ns and .metadata.name==($run+"-"+$role) and .metadata.labels["trg32.io/calibration"]==$run and
 .metadata.labels["trg32.io/role"]==$role and (.metadata.ownerReferences//[]|length)==0 and
 (.spec|.nodeName==$node and .enableServiceLinks==false and .automountServiceAccountToken==false and .restartPolicy=="Never" and .activeDeadlineSeconds==125 and
 ((.hostPID//false) or (.hostNetwork//false) or (.hostIPC//false) or (.shareProcessNamespace//false)|not) and
 (.containers|length)==1 and ((.initContainers//[])|length)==0 and ((.volumes//[])|length)==0 and
 ((.ephemeralContainers//[])|length)==0 and .containers[0].name==$role and .containers[0].image==$image and
 ((.containers[0].command//[])|length)==0 and ((.containers[0].args//[])|length)==0 and
 (.containers[0]|.lifecycle==null and (.volumeMounts//[]|length)==0 and (.volumeDevices//[]|length)==0) and
 (.containers[0].securityContext| .runAsUser==(if $role=="target" then 0 else 10001 end) and .privileged==false and .allowPrivilegeEscalation==false and .seccompProfile.type=="RuntimeDefault" and
 .readOnlyRootFilesystem==true and .capabilities.drop==["ALL"] and
 ((.capabilities.add//[])|sort)==(if $role=="target" then ["BPF","NET_ADMIN"] else [] end)))' >/dev/null
}
mkdir -m 700 -- "$run"
cp -- "$LEAF_RECEIPT" "$run/leaf.json"
keydir=$(mktemp -d)
seal(){
 local rc=$? role p phase uid verified=false
 trap - EXIT
 set +e
 rm -f -- "$keydir/issuer.pem" "$keydir/message"
 rmdir -- "$keydir"
 if scope;then verified=true;else rc=3;fi
 for role in witness target client;do
  [[ -f $run/$role.uid ]] || continue
  uid=$(<"$run/$role.uid")
  p=$(k get pod "$run-$role" -o json) || { rc=3; continue; }
  if ! verify "$role" <<<"$p" || [[ $(jq -r '.metadata.uid' <<<"$p") != "$uid" ]];then rc=3; continue;fi
  phase=$(jq -r '.status.phase' <<<"$p")
  if [[ $phase != Succeeded && $phase != Failed ]];then rc=3;fi
  jq -c '{uid:.metadata.uid,role:.spec.containers[0].name,worker:.spec.nodeName,phase:.status.phase,
   ip:.status.podIP,image:.status.containerStatuses[0].imageID,runtime:.status.containerStatuses[0].containerID,
   restarts:.status.containerStatuses[0].restartCount,exit_code:.status.containerStatuses[0].state.terminated.exitCode,finished:.status.containerStatuses[0].state.terminated.finishedAt}' <<<"$p" > "$run/$role.identity.json"
  k logs "$run-$role" -c "$role" > "$run/$role.jsonl" || rc=3
  jq -e --arg pin "$IMAGE_DIGEST" '.phase=="Succeeded" and .restarts==0 and .exit_code==0 and (.image|endswith($pin)) and (.runtime|test("^containerd://[a-f0-9]{64}$"))' "$run/$role.identity.json" >/dev/null || rc=3
 done
 jq -n --arg run "$run" --arg node "$node" --arg ns "$ns" --arg cluster "$KUBE_SYSTEM_UID" --arg namespace_uid "$NS_UID" \
 --arg node_uid "$NODE_UID" --arg boot "$BOOT_ID" --arg image "$IMAGE_DIGEST" --argjson rc "$rc" --arg leaf_ns_uid "$leaf_ns_uid" --argjson verified "$verified" \
 '{recovered:true,original_exit:null,run:$run,node:$node,ns:$ns,cluster:$cluster,ns_uid:$namespace_uid,node_uid:$node_uid,boot:$boot,image:$image,exit:$rc,scope_verified:$verified,leaf_ns_uid:$leaf_ns_uid}' > "$run/identity.json" || rc=3
 (cd "$run" && sha256sum -- * > SHA256SUMS && sha256sum --quiet -c SHA256SUMS) || rc=3
 echo "$run receipt exit=$rc" >&2
 exit "$rc"
}
# No launches. The receipt exit status concerns this second read only.
for role in witness target client;do
 p=$(k get pod "$run-$role" -o json)
 verify "$role" <<<"$p"
 jq -e '.status.phase=="Succeeded" and .status.containerStatuses[0].restartCount==0 and .status.containerStatuses[0].state.terminated.exitCode==0' <<<"$p" >/dev/null
 jq -er .metadata.uid <<<"$p" > "$run/$role.uid"
 if [[ $role != client ]];then
    k logs "$run-$role" -c "$role" | jq -c 'select(.event=="ready")' > "$run/$role.ready.json"
 fi
 if [[ $role == target ]]; then
    jq -er '.spec.containers[0].env[] | select(.name=="PUBLIC_KEY")|.value' <<<"$p" > "$run/public.b64"
 elif [[ $role == client ]];then
    jq -er '.spec.containers[0].env[] | select(.name=="REQUESTS")|.value' <<<"$p" > "$run/commands.json"
    jq -er '.spec.containers[0].env[] | select(.name=="TICKETS")|.value' <<<"$p" > "$run/tickets.json"
 fi
done
scope
seal
