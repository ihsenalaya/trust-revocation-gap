#!/bin/bash
# C only. Start the agent for the exact target Pod waiting in its init.
# Never scale, replace or patch a workload here.
set -euo pipefail
shopt -s inherit_errexit
umask 077
cfg=$1;inv=$2;template=$3;action=$4
[[ $action == dry || $action == create ]]
run=$(jq -er 'select(.backend=="C")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
k(){ kubectl --request-timeout=8s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 [[ $(k get namespace trg31-protected -o jsonpath='{.metadata.uid}') == "$(jq -er .namespace_uid "$inv")" ]]
 [[ $(k get namespace trg31-system -o jsonpath='{.metadata.uid}') == "$(jq -er .system_uid "$inv")" ]]
 k get node "$node" -o json | jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].node_uids[0] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[0] and
 .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null and
 any(.status.conditions[];.type=="Ready" and .status=="True") and all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
 sys get configmap "$run" -o json | jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].journal_uid and .metadata.deletionTimestamp==null and (.data.record|fromjson|.State=="TRUSTED" and
 .Binding.AssessmentUID==$i[0].assessment_uid and .Binding.WorkloadUID==$i[0].workload_uid) and (.data.signature|length)==88' >/dev/null
 k get validatingwebhookconfiguration trg31-guard -o json | jq -e --arg r "$run" --slurpfile c "$cfg" '
 .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and (.webhooks|length)==1 and
 (.webhooks[0]|.failurePolicy=="Fail" and .clientConfig.caBundle==$c[0].webhook_ca and
 .clientConfig.service.namespace=="trg31-system" and .clientConfig.service.name=="webhook" and
 .namespaceSelector.matchLabels=={"kubernetes.io/metadata.name":"trg31-protected"} and
 .rules[0].operations==["CREATE","UPDATE"] and .rules[0].resources==["pods","pods/ephemeralcontainers"])' >/dev/null
}
scope
pro get deployment target -o json | jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].workload_uid and .metadata.deletionTimestamp==null and .spec.replicas==1' >/dev/null
pro get artifacttrustassessments.trust.trustgap.io assessment -o json | jq -e --slurpfile i "$inv" '
 .metadata.uid==$i[0].assessment_uid and .metadata.deletionTimestamp==null and .status.trustState=="TRUSTED" and
 .status.observedGeneration==.metadata.generation' >/dev/null
pod=''
for _ in {1..18};do
 all=$(pro get pods -o json)
 if jq -e '(.items|length)==1 and .items[0].status.initContainerStatuses[0].state.running!=null' <<<"$all" >/dev/null;then
  pod=$(jq -c '.items[0]' <<<"$all")
  break
 fi
 sleep 1
done
[[ -n $pod ]]
uid=$(jq -er --slurpfile c "$cfg" --arg r "$run" --arg n "$node" '
 select(.metadata.deletionTimestamp==null and .spec.nodeName==$n and .spec.nodeSelector["kubernetes.io/hostname"]==$n and
 .metadata.labels["trg31.io/target"]=="target" and (.metadata.ownerReferences|length)==1 and
 .metadata.ownerReferences[0].kind=="ReplicaSet" and .metadata.ownerReferences[0].controller==true and
 .spec.automountServiceAccountToken==false and (.spec.volumes|length)==2 and
 any(.spec.volumes[];.name=="gate" and .hostPath.path==("/run/"+$r) and .hostPath.type=="DirectoryOrCreate") and
 (.spec.containers|length)==1 and .spec.containers[0].image==$c[0].images.probe and
 (.spec.initContainers|length)==1 and .spec.initContainers[0].image==$c[0].images.gate and
 (.status.initContainerStatuses[0]|.name=="trg31-gate" and .restartCount==0 and
 (.containerID|test("^containerd://[a-f0-9]{64}$")) and
 (.imageID|split("@")|last)==($c[0].images.gate|split("@")|last)))|.metadata.uid' <<<"$pod")
[[ $uid =~ ^[0-9a-f-]{36}$ ]]
rs=$(jq -er '.metadata.ownerReferences[0].name' <<<"$pod")
[[ $rs =~ ^target-[a-z0-9-]+$ ]]
pro get replicaset "$rs" -o json | jq -e --slurpfile i "$inv" --argjson p "$pod" '
 .metadata.deletionTimestamp==null and .metadata.uid==$p.metadata.ownerReferences[0].uid and (.metadata.ownerReferences|length)==1 and
 (.metadata.ownerReferences[0]|.uid==$i[0].workload_uid and .name=="target" and .kind=="Deployment" and .controller==true)' >/dev/null
case $(jq -er .status.qosClass <<<"$pod") in
 BestEffort) qos=besteffort;;
 Burstable) qos=burstable;;
 Guaranteed) qos='';;
 *) exit 3;;
esac
prefix=kubepods
parent=/sys/fs/cgroup/kubepods.slice
if [[ -n $qos ]];then prefix="$prefix-$qos"; parent="$parent/$prefix.slice";fi
path="$parent/$prefix-pod$(tr '-' '_' <<<"$uid").slice"
render(){
 jq -ce --arg uid "$uid" --arg r "$run" --arg path "$path" --arg role "$1" '
 .items[]|select(.metadata.name==($r+"-"+$role))|
 (.spec.volumes[]|select(.name=="cg").hostPath.path)=$path |
 (.spec.containers[0].env[]|select(.name=="TRG32_TARGET_POD_UID").value)=$uid' "$template"
}
verify(){
 jq -e --arg role "$1" --arg uid "$uid" --arg path "$path" --arg run "$run" --slurpfile c "$cfg" --slurpfile i "$inv" '
 .kind=="Pod" and .metadata.namespace=="trg31-system" and .metadata.name==($run+"-"+$role) and
 .metadata.labels["trg32.io/pilot"]==$run and (.metadata.ownerReferences//[]|length)==0 and .metadata.deletionTimestamp==null and
 (.spec|.serviceAccountName==$role and .automountServiceAccountToken==true and
 .nodeSelector["kubernetes.io/hostname"]==$i[0].nodes[0] and .restartPolicy=="Never" and
 .securityContext.seccompProfile.type=="RuntimeDefault" and
 ((.hostPID//false) or (.hostIPC//false) or (.hostNetwork//false) or (.shareProcessNamespace//false)|not) and
 (.containers|length)==1 and (.initContainers//[]|length)==0 and (.ephemeralContainers//[]|length)==0 and
 ([.volumes[]|select(.hostPath)|[.name,.hostPath.path,.hostPath.type]]|sort)==
 ([["cg",$path,"Directory"],["gate","/run/"+$run,"Directory"],["pins","/sys/fs/bpf/"+$run,"DirectoryOrCreate"]]+
  (if $role=="agent" then [["proofs","/var/lib/trg32/"+$i[0].namespace_uid,"DirectoryOrCreate"]] else [] end)|sort) and
 ([.volumes[]|select(.secret)|.secret.secretName]==(if $role=="agent" then ["trg31-agent"] else [] end)) and
 (.containers[0]|.image==$c[0].images.agent and .name==$role and
 .args==(if $role=="agent" then ["run"] else ["hold"] end) and (.command//[]|length)==0 and
 (.env|map(select(.name=="TRG32_TARGET_POD_UID").value))==[$uid] and
 (.env|map(select(.name=="TRG32_NODE_BOOT").value))==[$i[0].boots[0]] and
 any(.volumeMounts[];.name=="cg" and .mountPath=="/host/cgroup" and .readOnly==true) and
 .securityContext.runAsUser==0 and (.securityContext.privileged==null or .securityContext.privileged==false) and .securityContext.allowPrivilegeEscalation==false and
 .securityContext.readOnlyRootFilesystem==true and .securityContext.capabilities.drop==["ALL"] and
 (.securityContext.capabilities.add|sort)==["BPF","NET_ADMIN"]))' >/dev/null
}
for role in agent retire;do
 existing=$(sys get pod "$run-$role" -o name --ignore-not-found)
 [[ -z $existing ]]
 body=$(render "$role")
 verify "$role" <<<"$body"
 sys create --dry-run=server -f - -o json <<<"$body" |verify "$role"
done
if [[ $action == dry ]];then echo dry-only; exit;fi
for role in agent retire;do
 body=$(render "$role")
 record=$(sys create -f - -o json <<<"$body")
 jq -ce --arg uid "$uid" '{target_uid:$uid,name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion}' <<<"$record"
 verify "$role" <<<"$record"
done
