#!/bin/bash
# One run only. Invoke on the authorised private lab after matching inventory.
set -euo pipefail
run=$1 mode=$2 node=$3 boot=$4 cluster=$5 img=$6
[[ $run =~ ^trg32-rv-[ab][0-9]{2}$ && $mode =~ ^(watch|periodic)$ && $img =~ @sha256:[0-9a-f]{64}$ ]]
sys=trg31-system
ns=trg31-controls
sel=trg32.io/revoke=$run
d=$(mktemp -d)
test "$(kubectl get ns kube-system -o jsonpath='{.metadata.uid}')" = "$cluster"
kubectl get node "$node" -o json | jq -e --arg b "$boot" '.status.nodeInfo.bootID==$b and any(.status.conditions[];.type=="Ready" and .status=="True")' >/dev/null
nsuid=$(kubectl get ns "$ns" -o jsonpath='{.metadata.uid}')
for s in "$sys" "$ns"; do
 kubectl get pods -n "$s" -l trg32.io/revoke -o json| jq -e 'all(.items[];.status.phase=="Failed" or .status.phase=="Succeeded")' >/dev/null
done
# No apply or patch. A name conflict cannot overwrite anything.
challenge=$(head -c 64 /dev/urandom |sha256sum|awk '{print $1}')
plan=$(printf %s "$challenge"|sha256sum|awk '{print $1}')
export run mode node boot cluster img ns sys nsuid plan
capture(){
 rc=$?
 trap - EXIT
 set +e
 for role in controller agent target client witness;do
  s=$ns;case "$role" in agent|controller) s=$sys;;esac
  kubectl get pod -n "$s" "$run-$role" -o json 2>/dev/null |jq -ce --arg r "$run" 'select(.metadata.labels["trg32.io/revoke"]==$r)|{uid:.metadata.uid,ns:.metadata.namespace,node:.spec.nodeName,phase:.status.phase,ip:.status.podIP,containers:[.status.containerStatuses[]?|{imageID,containerID,restartCount,state}]}' >"$d/$role.json" || continue
  kubectl logs -n "$s" "$run-$role" >"$d/$role.log" 2>/dev/null
  if [[ $rc != 0 ]];then
   kubectl get events -n "$s" --field-selector "involvedObject.name=$run-$role" -o json|jq -c '[.items[]|{reason,message}]' >"$d/$role.events"
  fi
 done
 for s in "$sys" "$ns";do
  types=pods; if [[ $s == "$sys" ]];then types=pods,cm,sa,role,rolebinding;fi
  kubectl get "$types" -n "$s" -l "$sel" -o json | jq -c '[.items[]|{kind,name:.metadata.name,ns:.metadata.namespace,uid:.metadata.uid}]' >"$d/$s.json"
 done
 printf '%s\n' "$rc" >"$d/code"
 echo ARCHIVE
 tar cf - -C "$d" . |base64
 echo END
 exit 0
}
trap capture EXIT
jq -nc '
 def meta($n): {namespace:env.sys,name:$n,labels:{"trg32.io/revoke":env.run}};
 {apiVersion:"v1",kind:"List",items:([{apiVersion:"v1",kind:"ConfigMap",metadata:meta(env.run)}]+
 [("controller","agent") as $role| (env.run+"-"+$role) as $n|
 {apiVersion:"v1",kind:"ServiceAccount",metadata:meta($n)},
 {apiVersion:"rbac.authorization.k8s.io/v1",kind:"Role",metadata:meta($n),rules:[{apiGroups:[""],resources:["configmaps"],resourceNames:[env.run],
 verbs:(if $role=="controller" then ["get","update"] else ["get","watch"] end)}]},
 {apiVersion:"rbac.authorization.k8s.io/v1",kind:"RoleBinding",metadata:meta($n),roleRef:{apiGroup:"rbac.authorization.k8s.io",kind:"Role",name:$n},subjects:[{kind:"ServiceAccount",namespace:env.sys,name:$n}]}])}'|kubectl create -f - -o name
journal=$(kubectl get cm -n "$sys" "$run" -o jsonpath='{.metadata.uid}')
assess=$(kubectl get sa -n "$sys" "$run-controller" -o jsonpath='{.metadata.uid}')
export journal assess
jq -nc '{run:env.run,mode:env.mode,image:env.img,node:env.node,boot:env.boot,cluster:env.cluster,nsuid:env.nsuid,plan:env.plan,journal:env.journal,assess:env.assess}' >"$d/context.json"
pod(){
 jq -nc --arg role "$1" '
 def field($n;$p):{name:$n,valueFrom:{fieldRef:{fieldPath:$p}}};
 def vars: to_entries | map({name:.key,value:.value});
 ($role=="agent") as $agent| ($agent or $role=="controller") as $api|
 (env.run+"-"+$role) as $n|
 {apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:(if $api then env.sys else env.ns end),labels:{"trg32.io/revoke":env.run}},
 spec:({restartPolicy:"Never",enableServiceLinks:false,terminationGracePeriodSeconds:1,activeDeadlineSeconds:165,
 nodeName:env.node,automountServiceAccountToken:$api,containers:[
 ({name:"lab",image:env.img,imagePullPolicy:"IfNotPresent",command:(if $api then ["/exercise"] else ["python3","-IBS","/probes.py"] end),
 env:(({RUN:env.run,ROLE:$role,BOOT:env.boot,PLAN_SHA:env.plan}|vars)+
 (if $api then ({CID:env.cid,POD_UID:env.target_uid,NODE:env.node,ASSESS_UID:env.assess,IMAGE:env.img,JOURNAL_UID:env.journal,CLUSTER_UID:env.cluster,NS_UID:env.nsuid}|vars)
 else [field("POD";"metadata.uid"),field("IP";"status.podIP")] end)+
 (if $agent then [field("TRG32_SELF_UID";"metadata.uid")]+({MODE:env.mode,AUTH_IP:env.auth,PUBLIC:env.pub,SOURCE:env.source,
 TRG32_TARGET_POD_UID:env.target_uid,TRG32_TARGET_CGROUP:env.cg,CHALLENGE:env.challenge,TARGET_IP:env.target_ip,TARGET_UID:env.target_uid,CLIENT_IP:env.client_ip,CLIENT_UID:env.client_uid,WITNESS_IP:env.witness_ip,WITNESS_UID:env.witness_uid}|vars) else [] end)),
 securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,runAsNonRoot:($agent|not),runAsUser:(if $agent then 0 else 10001 end),
 seccompProfile:{type:"RuntimeDefault"},capabilities:{drop:["ALL"],add:(if $agent then ["NET_ADMIN","BPF"] else [] end)}}}
 + (if $agent then {volumeMounts:[{name:"cg",mountPath:"/host/cgroup",readOnly:true,recursiveReadOnly:"Enabled"}]} else {} end))]}
 + (if $api then {serviceAccountName:$n} else {} end)
 + (if $agent then {volumes:[{name:"cg",hostPath:{path:env.cg,type:"Directory"}}]} else {} end))}'
}
for r in target client witness;do pod "$r";done |jq -cs '{apiVersion:"v1",kind:"List",items:.}' | kubectl create -f - -o name
kubectl wait pod -n "$ns" -l "$sel" --for=condition=Ready --timeout=40s
for r in target client witness;do
 j=$(kubectl get pod -n "$ns" "$run-$r" -o json)
 jq -e --arg sha "${img##*@}" --arg n "$node" '.spec.nodeName==$n and .status.qosClass=="BestEffort" and (.status.containerStatuses|length)==1 and (.status.containerStatuses[0].imageID|endswith($sha))' <<<"$j" >/dev/null
 export "${r}_uid=$(jq -r .metadata.uid <<<"$j")" "${r}_ip=$(jq -r .status.podIP <<<"$j")"
 if [[ $r == target ]];then cid=$(jq -r '.status.containerStatuses[0].containerID|sub("^containerd://";"")' <<<"$j");fi
done
export cid
pod controller|kubectl create -f - -o name
kubectl wait pod -n "$sys" "$run-controller" --for=condition=Ready --timeout=20s
auth=$(kubectl get pod -n "$sys" "$run-controller" -o jsonpath='{.status.podIP}')
keys=$(kubectl logs -n "$sys" "$run-controller"|jq -ce 'select(.k=="keys")')
pub=$(jq -r .public <<<"$keys")
source=$(jq -r .source <<<"$keys")
cg="/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod${target_uid//-/_}.slice"
export auth pub source cg challenge
pod agent|kubectl create -f - -o name
unset challenge
for t in {1..35};do
 phase=$(kubectl get pod -n "$sys" "$run-agent" -o jsonpath='{.status.phase}')
 case "$phase" in Failed) exit 7;; Succeeded) break;; esac
 sleep 1
done
[[ $phase == Succeeded ]]
kubectl wait pod -n "$ns" -l "$sel" --for=jsonpath='{.status.phase}'=Succeeded --timeout=8s
kubectl wait pod -n "$sys" -l "$sel" --for=jsonpath='{.status.phase}'=Succeeded --timeout=8s
