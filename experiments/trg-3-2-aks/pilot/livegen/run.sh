#!/bin/bash
# Inputs are public execution pins. No credentials enter the Pods or the archive.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=$1;action=$2
[[ $action == execute || $action == dry ]]
run=$(jq -er .run "$cfg")
node=$(jq -er .node "$cfg")
ns=$(jq -er .ns "$cfg")
sys=$(jq -er .sys "$cfg")
img=$(jq -er .image "$cfg")
[[ $run =~ ^trg32-livegen-[au]-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $img =~ ^[a-z0-9]+\.azurecr\.io/trg/d32-livegen@sha256:[0-9a-f]{64}$ ]]
[[ $ns =~ ^trg31-hc-[au]$ && $sys =~ ^trg31-hc-[au]$ && $sys != "$ns" && $run == "trg32-livegen-${ns: -1}-"* ]]
for id in "$KUBE_SYSTEM_UID" "$NS_UID" "$JOURNAL_NS_UID" "$NODE_UID" "$BOOT_ID";do [[ $id =~ ^[0-9a-f-]{36}$ ]];done
k(){ kubectl --request-timeout=8s "$@"; }
space(){ if [[ $1 == journal ]];then echo "$sys";else echo "$ns";fi; }
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]] || return 1
 [[ $(k get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$NS_UID" ]] || return 1
 [[ $(k get namespace "$sys" -o jsonpath='{.metadata.uid}') == "$JOURNAL_NS_UID" ]] || return 1
 k get node "$node" -o json|jq -e --arg b "$BOOT_ID" --arg n "$node" --arg u "$NODE_UID" '
 .metadata.uid==$u and .metadata.labels["kubernetes.io/hostname"]==$n and .status.nodeInfo.bootID==$b and
 .status.nodeInfo.architecture=="amd64" and .status.nodeInfo.operatingSystem=="linux" and
 (.status.nodeInfo.containerRuntimeVersion|startswith("containerd://")) and
 any(.status.conditions[];.type=="Ready" and .status=="True") and
 all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
}
scope
valid(){
 jq -e --arg node "$node" --arg r "$2" --arg n "$(space "$2")" --arg run "$run" --arg img "$img" '
 .apiVersion=="v1" and .kind=="Pod" and .metadata.name==($run+"-"+$r) and .metadata.namespace==$n and
 .metadata.labels["trg32.io/livegen"]==$run and .metadata.ownerReferences==null and .metadata.deletionTimestamp==null and
 (.spec|.nodeSelector["kubernetes.io/hostname"]==$node and .restartPolicy=="Never" and .activeDeadlineSeconds==180 and
 .serviceAccountName=="workload" and .automountServiceAccountToken==false and .enableServiceLinks==false and
 (.hostNetwork!=true and .hostPID!=true and .hostIPC!=true and .shareProcessNamespace!=true) and
 .securityContext.seccompProfile.type=="RuntimeDefault" and (.containers|length)==1 and
 (.initContainers//[]|length)==0 and (.ephemeralContainers//[]|length)==0 and
 (if $r=="journal" then (.volumes|length)==1 and .volumes[0].emptyDir.medium=="Memory" and .volumes[0].name=="release"
 else (.volumes//[]|length)==0 end) and
 (.containers[0]|.name==$r and .image==$img and .command==null and .args==null and .envFrom==null and .lifecycle==null and
 (.env|map(.name)|sort)==(["RUN","ROLE","IMAGE","POD_UID","POD_IP","NS"]+(if $r=="journal" then [] else ["SOURCE_KEY","AUTHORITY_KEY","AUTHORITY_IP","AUTHORITY_UID"] end)|sort) and
 (.securityContext|.runAsUser==10001 and .runAsNonRoot and .readOnlyRootFilesystem and .allowPrivilegeEscalation==false and .privileged!=true and .capabilities.drop==["ALL"] and (.capabilities.add//[]|length)==0)))' "$1" >/dev/null
}
for role in journal client target;do
 jq -ce --arg r "$role" '.[$r]' "$cfg"|valid - "$role"
 prev=$(k -n "$(space "$role")" get pod "$run-$role" --ignore-not-found -o name)
 [[ -z $prev ]]
done
if [[ $action == dry ]];then
 for role in journal client target;do
  jq -ce --arg r "$role" '.[$r]' "$cfg"|k -n "$(space "$role")" create --dry-run=server -f - -o json|valid - "$role"
 done
 echo dry-only
 exit 0
fi
mkdir -m 700 -- "$run"
cp "$cfg" "$run/render.json"
stage=setup
identity(){
 local r=$1 file=$2 name="$run-$1" space uid
 space=$(space "$r") || return 1
 uid=$(jq -er .uid "$run/$r.created.json") || return 1
 k -n "$space" get pod "$name" -o json |jq -ce --arg uid "$uid" --arg n "$node" '
 select(.metadata.uid==$uid and .spec.nodeName==$n and (.status.containerStatuses|length)==1)|
 {kind,apiVersion,metadata:(.metadata|{name,uid,labels,ownerReferences,deletionTimestamp,namespace,resourceVersion}),
 spec:(.spec|.containers|=map(.env|=map(select(.name|IN("RUN","ROLE","IMAGE","POD_UID","POD_IP","NS","AUTHORITY_KEY","AUTHORITY_IP","AUTHORITY_UID","SOURCE_KEY"))))),
 status:(.status|{phase,podIP,containerStatuses:[.containerStatuses[0]|{name,imageID,containerID,restartCount,state}]})}' > "$file" || return 1
 valid "$file" "$r" || return 1
}
seal(){
 local rc=$? role ok=false bundle
 trap - EXIT
 set +e
 if scope;then
  ok=true
  for role in journal client target;do
   [[ -s $run/$role.created.json ]] || continue
   if ! identity "$role" "$run/$role.id.json";then rc=3;continue;fi
   k -n "$(space "$role")" logs "$run-$role" -c "$role" > "$run/$role.log" || rc=3
  done
 else rc=4;fi
 jq -nc --arg stage "$stage" --argjson rc "$rc" --argjson ok "$ok" --arg ns "$NS_UID" --arg journal "$JOURNAL_NS_UID" --arg cl "$KUBE_SYSTEM_UID" --arg b "$BOOT_ID" --arg node "$NODE_UID" '
 {stage:$stage,exit:$rc,scope:$ok,namespace:$ns,journal_namespace:$journal,cluster:$cl,boot:$b,node:$node}' > "$run/status.json" || exit 5
 (cd "$run" && for f in ./*.json ./*.log;do if [[ -f $f ]];then sha256sum "$f";fi;done > SHA256SUMS) || exit 5
 bundle=$(tar cf - -- "$run"|base64 -w0) || exit 5
 (( ${#bundle}<=380000 )) || exit 5
 printf '%s\n' "$bundle";exit "$rc"
}
trap seal EXIT
created(){
 local role=$1
 k -n "$(space "$role")" create -f - -o json|jq -ce --arg name "$run-$role" --arg ns "$(space "$role")" '
 select(.metadata.namespace==$ns and .metadata.name==$name and (.metadata.uid|length)==36)|
 {name:.metadata.name,namespace:.metadata.namespace,uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$run/$role.created.json"
}
running(){
 local role=$1 space
 space=$(space "$role")
 kubectl --request-timeout=55s -n "$space" wait --timeout=50s --for=condition=Ready "pod/$run-$role" >/dev/null
 identity "$role" "$run/$role.start.json"
 jq -e '.status.phase=="Running" and .status.containerStatuses[0].restartCount==0' "$run/$role.start.json" >/dev/null
 k -n "$space" logs "$run-$role" -c "$role" |jq -sec --slurpfile p "$run/$role.start.json" --arg role "$role" '
 select(length==1 and .[0].kind=="ready")|.[0].data|
 select(.Self.UID==$p[0].metadata.uid and .Self.IP==$p[0].status.podIP and .Self.Role==$role and
 (.Self.Key|test("^[A-Za-z0-9+/]{43}=$")))' > "$run/$role.intro.json"
}
stage=authority
jq -ce .journal "$cfg"|created journal
running journal
stage=peers
for role in client target;do
 jq -ce --arg role "$role" --slurpfile j "$run/journal.intro.json" '
 ($j[0]|{SOURCE_KEY:.Source,AUTHORITY_KEY:.Self.Key,AUTHORITY_UID:.Self.UID,AUTHORITY_IP:.Self.IP}) as $v |
 .[$role]|.spec.containers[0].env|=map(if .value=="PENDING" then .value=$v[.name] else . end)' "$cfg"|created "$role"
done
for role in client target;do running "$role";done
stage=admit
scope
jq -nc --arg run "$run" --arg img "$img" --arg ns "$NS_UID" --arg s "$ns" --arg j "$sys" --arg journal "$JOURNAL_NS_UID" --arg cl "$KUBE_SYSTEM_UID" --arg b "$BOOT_ID" --arg node "$NODE_UID" --slurpfile a "$run/journal.intro.json" --slurpfile c "$run/client.intro.json" --slurpfile t "$run/target.intro.json" '
 {Run:$run,Image:$img,Cluster:$cl,NS:$ns,Namespace:$s,JournalNamespace:$j,JournalNS:$journal,Node:$node,Boot:$b,Journal:$a[0].Self,Client:$c[0].Self,Target:$t[0].Self,Source:$a[0].Source}' > "$run/roster.json"
k -n "$sys" exec "$run-journal" -c journal -- /livegen admit "$(base64 -w0 "$run/roster.json")" >/dev/null
stage=complete
for role in journal client target;do
 kubectl --request-timeout=35s -n "$(space "$role")" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$run-$role" --timeout=30s >/dev/null
done
stage=sealed
