#!/bin/bash
set -euo pipefail
run=$1 mode=$2 node=$3 boot=$4 cluster=$5 img=$6 family=$7 phase=$8 lead=$9 ctrl=${10}
[[ $run =~ ^trg32-rx-[ab][0-9]{3}[a-z]$ && $mode =~ ^(watch|periodic)$ && $img =~ @sha256:[0-9a-f]{64}$ && $family =~ ^(paired|integrated)$ ]]
sys=trg31-system ns=trg31-controls sel="trg32.io/revoke=$run"
d=$(mktemp -d)
test "$(kubectl get ns kube-system -o jsonpath='{.metadata.uid}')" = "$cluster"
kubectl get node "$node" -o json |jq -e --arg b "$boot" '.status.nodeInfo.bootID==$b and any(.status.conditions[];.type=="Ready" and .status=="True")' >/dev/null
nsuid=$(kubectl get ns "$ns" -o jsonpath='{.metadata.uid}')
for s in "$sys" "$ns";do
 kubectl get pods -n "$s" -l trg32.io/revoke -o json|jq -e 'all(.items[];.status.phase=="Failed" or .status.phase=="Succeeded")' >/dev/null
done
challenge=$(head -c 64 /dev/urandom|sha256sum|awk '{print $1}')
plan=$(printf %s "$challenge"|sha256sum|awk '{print $1}')
export run mode node boot cluster img ns sys nsuid plan family phase lead ctrl
target="$run-target"
capture(){
 rc=$?
 trap - EXIT
 set +e
 for role in controller agent inspect target client witness;do
  s=$sys;pn=$run-$role
  case "$role" in client|witness|target) s=$ns;;esac
  [[ $role != target ]]||pn=$target
  kubectl get pod -n "$s" "$pn" -o json 2>/dev/null |jq -ce --arg r "$run" 'select(.metadata.labels["trg32.io/revoke"]==$r)|{uid:.metadata.uid,ns:.metadata.namespace,node:.spec.nodeName,phase:.status.phase,ip:.status.podIP,containers:[.status.containerStatuses[]?|{imageID,containerID,restartCount,state}]}' >"$d/$role.json" || continue
  kubectl logs -n "$s" "$pn" >"$d/$role.log" 2>/dev/null
  if [[ $rc != 0 ]];then kubectl get events -n "$s" --field-selector "involvedObject.name=$pn" -o json|jq -c '[.items[]|{reason,message}]' >"$d/$role.events";fi
 done
 for s in "$sys" "$ns";do
  types=pods; if [[ $s == "$sys" ]];then types=pods,cm,sa,role,rolebinding
  elif [[ $family == integrated ]];then types=pods,cm,role,rolebinding,deployments,artifacttrustassessments;fi
  kubectl get "$types" -n "$s" -l "$sel" -o json | jq -c '[.items[]|{kind,name:.metadata.name,ns:.metadata.namespace,uid:.metadata.uid}]' >"$d/$s.json"
 done
 if [[ $family == integrated ]];then
  kubectl get cm,networkpolicy -n "$ns" -l "trg31.io/target=$run" -o json | jq -c '[.items[]|{kind,name:.metadata.name,ns:.metadata.namespace,uid:.metadata.uid,labels:.metadata.labels,data,spec}]' >"$d/channel.json"
  kubectl get artifacttrustassessment "$run" -n "$ns" -o json | jq -c '{uid:.metadata.uid,status,spec}' >"$d/ata.json"
 fi
 printf '%s\n' "$rc" >"$d/code"
 echo ARCHIVE
 tar cf - -C "$d" . |base64
 echo END
 exit 0
}
trap capture EXIT
jq -nc '
 def meta($n): {namespace:env.sys,name:$n,labels:{"trg32.io/revoke":env.run}};
 {apiVersion:"v1",kind:"List",items:([{apiVersion:"v1",kind:"ConfigMap",metadata:meta(env.run),data:(if env.family=="integrated" then {bootstrap:"trg32/v1"} else {} end)}]+
 [("controller","agent") as $role| (env.run+"-"+$role) as $n|
 {apiVersion:"v1",kind:"ServiceAccount",metadata:meta($n)},
 {apiVersion:"rbac.authorization.k8s.io/v1",kind:"Role",metadata:meta($n),rules:[{apiGroups:[""],resources:["configmaps"],resourceNames:[env.run],
 verbs:(if $role=="controller" then ["get","update"] else ["get","watch"] end)}]},
 {apiVersion:"rbac.authorization.k8s.io/v1",kind:"RoleBinding",metadata:meta($n),roleRef:{apiGroup:"rbac.authorization.k8s.io",kind:"Role",name:$n},subjects:[{kind:"ServiceAccount",namespace:env.sys,name:$n}]}])}'|kubectl create -f - -o name
journal=$(kubectl get cm -n "$sys" "$run" -o jsonpath='{.metadata.uid}')
assess=$(kubectl get sa -n "$sys" "$run-controller" -o jsonpath='{.metadata.uid}')
export journal assess
pod(){
 jq -nc --arg role "$1" '
 def field($n;$p):{name:$n,valueFrom:{fieldRef:{fieldPath:$p}}};
 def vars: to_entries | map({name:.key,value:.value});
 ($role=="agent" or $role=="inspect") as $host|
 ($role=="agent" or $role=="controller") as $api|
 ($role=="controller" and env.family=="integrated") as $op|
 (env.run+"-"+$role) as $n|
 {apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:(if $api or $host then env.sys else env.ns end),labels:{"trg32.io/revoke":env.run}},
 spec:({restartPolicy:"Never",enableServiceLinks:false,terminationGracePeriodSeconds:1,activeDeadlineSeconds:165,
 nodeName:env.node,automountServiceAccountToken:$api,containers:[
 ({name:"lab",image:(if $op then env.ctrl else env.img end),imagePullPolicy:"IfNotPresent",command:(if $op then ["/operator"] elif $api or $host then ["/exercise"] else ["python3","-IBS","/probes.py"] end),
 env:(({RUN:env.run,ROLE:$role,BOOT:env.boot,PLAN_SHA:env.plan,FAMILY:env.family,PHASE:env.phase,LEAD:env.lead,HOLD_AFTER:(if env.family=="integrated" then "110" else "2" end)}|vars)+
 (if $api then ({CID:(env.cid//""),POD_UID:(env.target_uid//""),NODE:env.node,ASSESS_UID:env.assess,IMAGE:env.img,JOURNAL_UID:env.journal,CLUSTER_UID:env.cluster,NS_UID:env.nsuid,WORK_UID:(env.work_uid//"")}|vars)
 elif $host then ({CID:env.cid}|vars)
 else [field("POD";"metadata.uid"),field("IP";"status.podIP")] end)+
 (if $host then [field("TRG32_SELF_UID";"metadata.uid")]+({TRG32_TARGET_POD_UID:env.target_uid,TRG32_TARGET_CGROUP:env.cg}|vars) else [] end)+
 (if $role=="agent" then ({MODE:env.mode,AUTH_IP:env.auth,PUBLIC:env.pub,SOURCE:env.source,
 CHALLENGE:env.challenge,TARGET_IP:env.target_ip,TARGET_UID:env.target_uid,CLIENT_IP:env.client_ip,CLIENT_UID:env.client_uid,WITNESS_IP:env.witness_ip,WITNESS_UID:env.witness_uid}|vars) else [] end)),
 securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,runAsNonRoot:($host|not),runAsUser:(if $host then 0 else 10001 end),
 seccompProfile:{type:"RuntimeDefault"},capabilities:{drop:["ALL"],add:(if $host then ["NET_ADMIN","BPF"] else [] end)}}}
 + (if $host then {volumeMounts:([{name:"cg",mountPath:"/host/cgroup",readOnly:true,recursiveReadOnly:"Enabled"}]+(if $role=="agent" then [{name:"state",mountPath:"/state"}] else [] end))} else {} end))]}
 + (if $api then {serviceAccountName:$n} else {} end)
 + (if $host then {volumes:([{name:"cg",hostPath:{path:env.cg,type:"Directory"}}]+(if $role=="agent" then [{name:"state",emptyDir:{sizeLimit:"8Mi"}}] else [] end))} else {} end))}'
}
waitlog(){
 for t in {1..50};do
   if kubectl logs -n "$sys" "$run-$1" 2>/dev/null |awk -v key="$2" 'index($0,"\"k\":\""key"\""){v=1} END{exit !v}';then return;fi
   local st=$(kubectl get pod "$run-$1" -n "$sys" -o jsonpath='{.status.phase}')
   [[ $st != Failed && $st != Succeeded ]]||return 1
   sleep 0.4
 done
 return 1
}

if [[ $family == integrated ]];then
 jq -nc '
 def meta($n): {namespace:env.ns,name:$n,labels:{"trg32.io/revoke":env.run}};
 def rule($group;$r;$v):{apiGroups:[$group],resources:[$r],verbs:$v};
 {apiVersion:"v1",kind:"List",items:([{apiVersion:"trust.trustgap.io/v1alpha1",kind:"ArtifactTrustAssessment",metadata:meta(env.run),
 spec:{artifactRef:env.img,workload:{kind:"Deployment",name:env.run,namespace:env.ns},criticality:"High",enforcementPolicy:{onDegraded:"quarantine",onRevoked:"quarantine",onUntrusted:"quarantine"},schedulingStrategy:"PeriodicUniform",sources:[{degradedCeiling:"12s",type:"ControlledEvidence",untrustedCeiling:"24s"}],stalenessBudget:"1s"}}]+
 [("controller","agent") as $role| (env.run+"-"+$role) as $n|
 {apiVersion:"rbac.authorization.k8s.io/v1",kind:"Role",metadata:meta($n),rules:([
 (rule("trust.trustgap.io";"artifacttrustassessments";["get"])+{resourceNames:[env.run]}),
 (rule("apps";"deployments";["get"])+{resourceNames:[env.run]}),
 (rule("";"configmaps";(if $role=="controller" then ["get","update"] else ["get"] end))+{resourceNames:["trg31-anchor-"+env.run,"trg31-decision-"+env.run]}),
 rule("";"pods";(if $role=="controller" then ["list"] else ["list","get"] end)),
 rule("apps";"replicasets";(if $role=="controller" then ["list"] else ["get"] end))]+
 (if $role=="controller" then [
 (rule("trust.trustgap.io";"artifacttrustassessments/status";["update"])+{resourceNames:[env.run]}),
 (rule("";"configmaps";["get"])+{resourceNames:["trustgap-controlled-evidence-"+env.run]}),rule("";"configmaps";["create"]),
 (rule("networking.k8s.io";"networkpolicies";["get"])+{resourceNames:["trustgap-quarantine-"+env.run]}),rule("networking.k8s.io";"networkpolicies";["create"])]
 else [] end))},
 {apiVersion:"rbac.authorization.k8s.io/v1",kind:"RoleBinding",metadata:meta($n),roleRef:{apiGroup:"rbac.authorization.k8s.io",kind:"Role",name:$n},subjects:[{kind:"ServiceAccount",namespace:env.sys,name:$n}]}])}'|kubectl create -f - -o name
 pod target|jq -c '.metadata.labels["trg31.io/target"]=env.run|.metadata.name=env.run | .spec.containers[0].name="app" |
 .spec.initContainers=[{name:"trg31-gate",image:env.img,command:["python3","-IBS","-c","import sys;sys.exit(0 if open(\"/proc/sys/kernel/random/boot_id\").read().strip()==\""+env.boot+"\" else 1)"],securityContext:.spec.containers[0].securityContext}]|
 .spec.restartPolicy="Always"|del(.spec.activeDeadlineSeconds)|
 {apiVersion:"apps/v1",kind:"Deployment",metadata:.metadata,spec:{replicas:0,selector:{matchLabels:{"trg31.io/target":env.run}},template:{metadata:{labels:.metadata.labels},spec:.spec}}}'|kubectl create -f - -o name
 pod controller|kubectl create -f - -o name
 waitlog controller ready
 assess=$(kubectl get artifacttrustassessment "$run" -n "$ns" -o jsonpath='{.metadata.uid}')
 work_uid=$(kubectl get deployment "$run" -n "$ns" -o jsonpath='{.metadata.uid}')
 export work_uid assess
 kubectl scale -n "$ns" deployment "$run" --current-replicas=0 --replicas=1
 for r in client witness;do pod "$r";done|jq -cs '{apiVersion:"v1",kind:"List",items:.}' |kubectl create -f - -o name
 kubectl rollout status -n "$ns" deployment "$run" --timeout=32s
 target=$(kubectl get pods -n "$ns" -l "trg31.io/target=$run" -o json|jq -er 'if (.items|length)==1 then .items[0].metadata.name else error("target") end')
else
 for r in target client witness;do pod "$r";done|jq -cs '{apiVersion:"v1",kind:"List",items:.}' |kubectl create -f - -o name
fi
kubectl wait pod -n "$ns" -l "$sel" --for=condition=Ready --timeout=35s
jq -nc '{run:env.run,mode:env.mode,image:env.img,node:env.node,boot:env.boot,cluster:env.cluster,nsuid:env.nsuid,plan:env.plan,journal:env.journal,assess:env.assess,work_uid:env.work_uid,family:env.family,controller:env.ctrl,phase:env.phase,lead:env.lead}' >"$d/context.json"
for r in target client witness;do
 pn=$run-$r
 [[ $r != target ]]||pn=$target
 j=$(kubectl get pod -n "$ns" "$pn" -o json)
 jq -e --arg sha "${img##*@}" --arg n "$node" '.spec.nodeName==$n and .status.qosClass=="BestEffort" and (.status.containerStatuses|length)==1 and (.status.containerStatuses[0].imageID|endswith($sha))' <<<"$j" >/dev/null
 export "${r}_uid=$(jq -r .metadata.uid <<<"$j")" "${r}_ip=$(jq -r .status.podIP <<<"$j")"
 if [[ $r == target ]];then cid=$(jq -r '.status.containerStatuses[0].containerID|sub("^containerd://";"")' <<<"$j");fi
done
cg="/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod${target_uid//-/_}.slice"
export cid cg
pod inspect|kubectl create -f - -o name
if [[ $family == paired ]];then pod controller|kubectl create -f - -o name;fi
waitlog inspect baseline
waitlog controller keys
auth=$(kubectl get pod -n "$sys" "$run-controller" -o jsonpath='{.status.podIP}')
keys=$(kubectl logs -n "$sys" "$run-controller"|jq -ce 'select(.k=="keys")')
pub=$(jq -r .public <<<"$keys")
source=$(jq -r .source <<<"$keys")
export auth pub source challenge
pod agent|kubectl create -f - -o name
unset challenge
for t in {1..30};do
 st=$(kubectl get pod -n "$sys" "$run-agent" -o jsonpath='{.status.phase}')
 case "$st" in Failed) exit 7;; Succeeded) break;; esac
 sleep 1
done
[[ $st == Succeeded ]]
kubectl wait pod -n "$sys" -l "$sel" --for=jsonpath='{.status.phase}'=Succeeded --timeout=6s
if [[ $family == paired ]];then kubectl wait pod -n "$ns" -l "$sel" --for=jsonpath='{.status.phase}'=Succeeded --timeout=8s;fi
