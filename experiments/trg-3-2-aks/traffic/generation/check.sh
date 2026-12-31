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
[[ $action == dry || $action == execute ]]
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
k get pods -o json | jq -e --arg run "$run" '
 all(.items[]; ((.metadata.name|startswith($run+"-"))|not) and
 ((.metadata.name|(startswith("trg32-tcp-") or startswith("trg32-gen-"))|not) or .status.phase=="Succeeded" or .status.phase=="Failed"))' >/dev/null

render(){
 jq -nc --arg run "$run" --arg role "$1" --arg ns "$ns" --arg node "$node" --arg image "$image" \
 --arg boot "$BOOT_ID" --arg nid "$NODE_UID" --arg nsid "$NS_UID" --arg pin "$IMAGE_DIGEST" --argjson extra "$2" '
 def field($name;$path): {name:$name,valueFrom:{fieldRef:{fieldPath:$path}}};
 {apiVersion:"v1",kind:"Pod",metadata:{name:($run+"-"+$role),namespace:$ns,
  labels:{"trg32.io/calibration":$run,"trg32.io/role":$role}},
  spec:{nodeName:$node,restartPolicy:"Never",enableServiceLinks:false,automountServiceAccountToken:false,
   activeDeadlineSeconds:125,terminationGracePeriodSeconds:3,
   containers:[{name:$role,image:$image,imagePullPolicy:"IfNotPresent",
    env:([field("POD_UID";"metadata.uid"),field("POD_IP";"status.podIP"),field("NS";"metadata.namespace")]+
      (({RUN:$run,ROLE:$role,NODE_UID:$nid,NS_UID:$nsid,BOOT_ID:$boot,IMAGE_DIGEST:$pin}+$extra)
      |to_entries|map({name:.key,value:.value}))),
    resources:{requests:{cpu:"50m",memory:"24Mi"},limits:{cpu:"300m",memory:"64Mi"}},
    securityContext:{privileged:false,allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,
      seccompProfile:{type:"RuntimeDefault"},runAsUser:(if $role=="target" then 0 else 10001 end),
      capabilities:({drop:["ALL"]}+(if $role=="target" then {add:["BPF","NET_ADMIN"]} else {} end))}
  }]}}'
}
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
if [[ $action == dry ]];then
 for role in witness target client;do render "$role" '{}' | k create --dry-run=server -f - -o json | verify "$role";done
 echo dry-only
 exit
fi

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
 '{run:$run,node:$node,ns:$ns,cluster:$cluster,ns_uid:$namespace_uid,node_uid:$node_uid,boot:$boot,image:$image,exit:$rc,scope_verified:$verified,leaf_ns_uid:$leaf_ns_uid}' > "$run/identity.json" || rc=3
 (cd "$run" && sha256sum -- * > SHA256SUMS && sha256sum --quiet -c SHA256SUMS) || rc=3
 echo "$run receipt exit=$rc" >&2
 exit "$rc"
}
trap seal EXIT
openssl genpkey -algorithm ED25519 -out "$keydir/issuer.pem"
pub=$(openssl pkey -in "$keydir/issuer.pem" -pubout -outform DER | tail -c 32 | base64 -w0)
[[ $pub =~ ^[A-Za-z0-9+/]{43}=$ ]]
printf '%s\n' "$pub" > "$run/public.b64"
create(){
 local role=$1 extra=$2 p uid
 scope
 render "$role" "$extra" | k create --dry-run=server -f - -o json | verify "$role"
 p=$(render "$role" "$extra" | k create -f - -o json)
 uid=$(jq -er .metadata.uid <<<"$p")
 printf '%s\n' "$uid" > "$run/$role.uid"
 verify "$role" <<<"$p"
}
ready(){
 local role=$1 p msg phase
 for _ in {1..32};do
  p=$(k get pod "$run-$role" -o json)
  [[ $(jq -r .metadata.uid <<<"$p") == "$(<"$run/$role.uid")" ]]
  phase=$(jq -r .status.phase <<<"$p")
  [[ $phase != Failed && $phase != Succeeded ]]
  if [[ $phase == Running ]];then
   msg=$(k logs "$run-$role" -c "$role")
   if jq -es --arg id "$(<"$run/$role.uid")" 'length==2 and all(.[];.uid==$id) and .[1].event=="ready"' <<<"$msg" >/dev/null;then
    jq -e --arg pin "$IMAGE_DIGEST" '(.status.containerStatuses[0].imageID|endswith($pin)) and .status.containerStatuses[0].restartCount==0' <<<"$p" >/dev/null
    jq -c 'select(.event=="ready")' <<<"$msg" > "$run/$role.ready.json"
    jq -er .status.podIP <<<"$p"
    return
   fi
  fi
  sleep 1
 done
 return 1
}
create witness "$(jq -nc --arg pub "$pub" '{PUBLIC_KEY:$pub}')"
wip=$(ready witness)
wid=$(<"$run/witness.uid")
create target "$(jq -nc --arg w "$wid" --arg ip "$wip" --arg key "$pub" --arg elf "$elf" '{WITNESS_UID:$w,WITNESS_IP:$ip,PUBLIC_KEY:$key,QUALIFIED_ELF:$elf}')"
tip=$(ready target)
tid=$(<"$run/target.uid")
nonce=$(jq -er .nonce "$run/target.ready.json")
group=$(jq -er .cgroup "$run/target.ready.json")
[[ $nonce =~ ^[a-f0-9]{64}$ && $group =~ ^[0-9]+$ ]]
requests='[]'
declare -a hashes
for tuple in 1:TRUSTED:0 2:REVOKED:2500 3:TRUSTED:5500;do
 IFS=: read -r g state offset <<<"$tuple"
 payload="trg32-leaf/v2|$run|$ns|$NS_UID|$NODE_UID|$BOOT_ID|$tid|$wid|$IMAGE_DIGEST|$elf|$group|$nonce|$g|$state|$offset"
 printf '%s' "$payload" > "$keydir/message"
 hashes[g]=$(sha256sum "$keydir/message"|cut -d" " -f1)
 sig=$(openssl pkeyutl -sign -rawin -inkey "$keydir/issuer.pem" -in "$keydir/message" | base64 -w0)
 requests=$(jq -nc --argjson prior "$requests" --arg msg "$payload" --arg sig "$sig" '$prior+[{Message:$msg,Signature:$sig}]')
done
printf '%s\n' "$requests" > "$run/commands.json"
# No key enters a Pod. Each exchange, including the negative controls,
# carries a separate ticket bound to its generation, flow and sequence.
tickets=$(
 for f in in_new in_keep out_new out_keep control_new control_keep;do
  for ((seq=0;seq<40;seq++));do
   g=1
   if ((seq>=28));then g=3;elif ((seq>=13));then g=2;fi
   printf 'trg32-op/v1|%s|%s|%d' "${hashes[g]}" "$f" "$seq" > "$keydir/message"
   printf '%s ' "$f"
   openssl pkeyutl -sign -rawin -inkey "$keydir/issuer.pem" -in "$keydir/message" | base64 -w0
   printf '\n'
  done
 done | jq -Rsc 'split("\n")|map(select(length>0)|split(" "))|reduce .[] as $r ({}; .[$r[0]]+=[$r[1]])'
)
jq -e 'length==6 and all(.[];length==40 and all(.[];length==88))' <<<"$tickets" >/dev/null
printf '%s\n' "$tickets" > "$run/tickets.json"
create client "$(jq -nc --arg tickets "$tickets" --arg w "$wid" --arg ip "$wip" --arg t "$tid" --arg tip "$tip" --arg r "$requests" '{WITNESS_UID:$w,WITNESS_IP:$ip,TARGET_UID:$t,TARGET_IP:$tip,REQUESTS:$r,TICKETS:$tickets}')"
for _ in {1..42};do
 pods=$(k get pods -l "trg32.io/calibration=$run" -o json)
 if jq -e '(.items|length)==3 and all(.items[];.status.phase=="Succeeded" or .status.phase=="Failed")' <<<"$pods" >/dev/null;then
  scope
  exit 0
 fi
 sleep 2
done
exit 2
