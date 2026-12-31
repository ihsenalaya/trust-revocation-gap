#!/bin/bash
# Single private experiment. No external traffic, token, service, role or persistent volume.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=$1; action=$2
[[ $action == read || $action == retire ]]
[[ $CFG_SHA256 =~ ^[0-9a-f]{64}$ && $(sha256sum "$cfg"|cut -d' ' -f1) == "$CFG_SHA256" ]]
run=$(jq -er .run "$cfg")
node=$(jq -er .node "$cfg")
img=$(jq -er .image "$cfg")
ns=trg31-hc-a
cs=trg31-hc-u
policy="$run-deny"
key=trg32.io/http-run
[[ $run == trg32-p2-01 && $node =~ ^aks-[0-9a-z-]+$ && $img =~ ^[a-z0-9]+\.azurecr\.io/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824$ ]]
for id in "$KUBE_SYSTEM_UID" "$NS_UID" "$JOURNAL_NS_UID" "$NODE_UID" "$BOOT_ID";do [[ $id =~ ^[0-9a-f-]{36}$ ]];done
k(){ kubectl --request-timeout=12s "$@"; }
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]] || return 1
 [[ $(k get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$NS_UID" ]] || return 1
 [[ $(k get namespace "$cs" -o jsonpath='{.metadata.uid}') == "$JOURNAL_NS_UID" ]] || return 1
 k get node "$node" -o json|jq -e --arg b "$BOOT_ID" --arg n "$node" --arg u "$NODE_UID" '
 .metadata.uid==$u and .metadata.labels["kubernetes.io/hostname"]==$n and .status.nodeInfo.bootID==$b and
 .status.nodeInfo.architecture=="amd64" and .status.nodeInfo.operatingSystem=="linux" and
 (.status.nodeInfo.containerRuntimeVersion|startswith("containerd://")) and
 any(.status.conditions[];.type=="Ready" and .status=="True") and
 all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
}
scope
# Scope is exactly two ended peers from the interrupted run. No other retirement.
root="$run-recovery"
mkdir -m 700 -- "$root"
cp "$cfg" "$root/render.json"
vacancy(){
 local where objs policies missing
 for where in "$ns" "$cs";do
  objs=$(k -n "$where" get pods -l "$key=$run" -o json)
  jq -e --arg ns "$ns" --arg s "$where" --arg r "$run" '
   ([.items[].metadata.name]|sort)==(if $ns==$s then [$r+"-target",$r+"-witness"] else [] end)' <<<"$objs" >/dev/null
  policies=$(k -n "$where" get networkpolicies -l "$key=$run" -o name)
  [[ -z $policies ]]
 done
 missing=$(k -n "$cs" get pod "$run-client" --ignore-not-found -o name)
 [[ -z $missing ]]
 missing=$(k -n "$ns" get networkpolicy "$policy" --ignore-not-found -o name)
 [[ -z $missing ]]
}
extract(){
 local role=$1
 k -n "$ns" get pod "$run-$role" -o json|jq -ceS --arg n "$node" --arg r "$run" --arg role "$role" --slurpfile cfg "$cfg" '
  $cfg[0].pods[$role] as $t|.spec.containers[0] as $c|.status.containerStatuses[0] as $q|
  select(.metadata.namespace=="trg31-hc-a" and .metadata.name==($r+"-"+$role)
   and .metadata.labels["trg32.io/http-run"]==$r and .metadata.labels["trg32.io/http-role"]==$role
   and .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0
   and (.metadata.finalizers//[]|length)==0 and .spec.nodeName==$n
   and .spec.automountServiceAccountToken==false and .spec.serviceAccountName=="workload" and
   .spec.restartPolicy=="Never" and .spec.hostNetwork!=true and .spec.hostPID!=true and .spec.hostIPC!=true and
   (.spec.containers|length)==1 and (.spec.initContainers//[]|length)==0 and
   (.spec.ephemeralContainers//[]|length)==0 and .spec.volumes[0].emptyDir.medium=="Memory"
   and $c.image==$cfg[0].image and $c.name=="http" and $c.command==$t.spec.containers[0].command and
   $c.args==[$r,$role,"{}"] and $c.securityContext.allowPrivilegeEscalation==false and
   $c.securityContext.privileged!=true and $c.securityContext.capabilities.drop==["ALL"] and
   .status.phase=="Succeeded" and $q.name=="http" and $q.restartCount==0 and $q.state.terminated.exitCode==0 and
   (.metadata.uid|test("^[a-f0-9-]{36}$")) and (.metadata.resourceVersion|test("^[a-zA-Z0-9._-]+$")))|
  {uid:.metadata.uid,rv:.metadata.resourceVersion,created:.metadata.creationTimestamp,name:.metadata.name,
   labels:(.metadata.labels|keys),namespace:.metadata.namespace,node:.spec.nodeName,phase:.status.phase,
   image:$c.image,observed_image:$q.imageID,container:$q.containerID,
   started:$q.state.terminated.startedAt,finished:$q.state.terminated.finishedAt,role:$role}'
}
vacancy
for role in target witness;do
 extract "$role" > "$root/$role.json"
 k -n "$ns" logs "$run-$role" -c http > "$root/$role.log"
 jq -se --slurpfile info "$root/$role.json" --arg r "$run" --arg role "$role" '
  .[0][0:4]==["start",$r,$role,$info[0].uid] and .[-1][0]=="end" and .[-1][3]==false
  and all(.[];.[0]=="start" or .[0]=="samples" or .[0]=="served" or .[0]=="baseline" or .[0]=="end")' "$root/$role.log" >/dev/null
 extract "$role" | cmp -s - "$root/$role.json"
done
jq -nc --arg ns "$NS_UID" --arg u "$JOURNAL_NS_UID" --arg cl "$KUBE_SYSTEM_UID" --arg n "$NODE_UID" --arg b "$BOOT_ID" --arg c "$CFG_SHA256" '
 {schema:"trg.p2.recovery/1",stage:"incomplete",verdict:"INCONCLUSIVE",client:false,policy:false,
  cluster:$cl,node:$n,boot:$b,namespace:$ns,client_namespace:$u,render_sha256:$c}' > "$root/status.json"
(cd "$root" && sha256sum ./*.json ./*.log > SHA256SUMS)
scope
vacancy
if [[ $action == read ]];then
 bundle=$(tar cf - -- "$root"|base64 -w0)
 (( ${#bundle} <= 450*1024 ))
 printf '%s\n' "$bundle";exit 0
fi
prior=$3
[[ -f $prior && ! -L $prior && $COPY_A_SHA256 =~ ^[0-9a-f]{64}$ && $COPY_A_SHA256 == "$COPY_B_SHA256" ]]
[[ $(sha256sum "$prior"|cut -d' ' -f1) == "$COPY_A_SHA256" ]]
for item in SHA256SUMS render.json status.json target.json witness.json target.log witness.log;do
 tar -xOf "$prior" "$root/$item" |cmp -s - "$root/$item"
done
for role in target witness;do
 extract "$role" |cmp -s - "$root/$role.json"
 jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:.uid,resourceVersion:.rv}}' "$root/$role.json"|
 k delete --raw="/api/v1/namespaces/$ns/pods/$run-$role" -f - >/dev/null
 missing=$(k -n "$ns" get pod "$run-$role" --ignore-not-found -o name)
 [[ -z $missing ]]
 echo "retired $role"
done
