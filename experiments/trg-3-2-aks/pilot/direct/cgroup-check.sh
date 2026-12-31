#!/bin/bash
# Single read-only Pod cgroup, no agent token or BPF privileges.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
k(){ kubectl --request-timeout=16s "$@"; }
sys(){ k -n trg31-system "$@"; }
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' settings.json)
node=$(jq -er '.nodes[0]' settings.json)
boot=$(jq -er '.boots[0]' inventory.json)
uid=$(jq -ser --arg run "$run" 'select(length==2 and .[0].name==$run+"-agent" and .[1].name==$run+"-retire" and .[0].target_uid==.[1].target_uid)|.[0].target_uid' agent-created.jsonl)
[[ $uid =~ ^[0-9a-f-]{36}$ && $node =~ ^aks-[a-z0-9-]+$ && $run == trg32-pilot-c-02 && $REGISTRY =~ ^[a-z0-9]{5,50}\.azurecr\.io$ ]]
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 jq -e --arg k "$KUBE_SYSTEM_UID" --arg run "$run" --arg node "$node" '.cluster_uid==$k and .run==$run and .nodes[0]==$node' inventory.json >/dev/null
 for ns in system protected;do
   key=$ns
   if [[ $ns == protected ]];then key=namespace;fi
   k get namespace "trg31-$ns" -o json |jq -e --slurpfile i inventory.json --arg key "$key" --arg run "$run" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i inventory.json '
 .metadata.uid==$i[0].node_uids[0] and .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[0]' >/dev/null
}
scope
target(){
 k -n trg31-protected get pods -o json|jq -ce --arg uid "$uid" --arg node "$node" --slurpfile c settings.json '
 select((.items|length)==1)|.items[0]|select(.metadata.uid==$uid and .metadata.deletionTimestamp==null and .spec.nodeName==$node and
 .spec.containers[0].image==$c[0].images.probe and (.spec.initContainers|length)==1 and
 .spec.initContainers[0].image==$c[0].images.gate and .status.initContainerStatuses[0].name=="trg31-gate" and
 (.status.initContainerStatuses[0].restartCount|type=="number") and .status.initContainerStatuses[0].state.running!=null)|
 {cid:.status.initContainerStatuses[0].containerID,qos:.status.qosClass,restarts:.status.initContainerStatuses[0].restartCount,since:.status.initContainerStatuses[0].state.running.startedAt}'
}
first=$(target)
cid=$(jq -er .cid <<<"$first")
[[ $cid =~ ^containerd://[0-9a-f]{64}$ ]]
case $(jq -er .qos <<<"$first") in
 BestEffort) qos=besteffort;;
 Burstable) qos=burstable;;
 Guaranteed) qos='';;
 *) exit 3;;
esac
prefix=kubepods
parent=/sys/fs/cgroup/kubepods.slice
if [[ -n $qos ]];then prefix="$prefix-$qos"; parent="$parent/$prefix.slice";fi
path="$parent/$prefix-pod$(tr '-' '_' <<<"$uid").slice"
live_agent(){
 sys get pod "$run-agent" -o json|jq -e --arg node "$node" --arg path "$path" --slurpfile a agent-created.jsonl --slurpfile c settings.json '
 .metadata.uid==$a[0].uid and .metadata.deletionTimestamp==null and .spec.nodeName==$node and
 .spec.containers[0].image==$c[0].images.agent and .status.phase=="Running" and
 [.spec.volumes[]|select(.name=="cg")|.hostPath]==[{path:$path,type:"Directory"}] and
 any(.spec.containers[0].volumeMounts[];.name=="cg" and .mountPath=="/host/cgroup" and .readOnly==true)' >/dev/null
}
live_agent
img=$REGISTRY/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824
name=$run-cgcheck
code=$(cat <<'PY'
import os,json,re,stat,ctypes
o={'version':'cg-readonly-v1'}
try:
 if open('/proc/sys/kernel/random/boot_id').read().strip()!=os.environ['BOOT']:raise ValueError()
 rows=[r.split() for r in open('/proc/self/mountinfo') if r.split()[4]=='/host/cgroup']
 row,=rows
 expected=os.environ['BOUND'].removeprefix('/sys/fs/cgroup')
 path=row[3]
 o.update(boot_ok=True,fs=row[row.index('-')+1],ro='ro' in row[5].split(','),absolute=path==expected,
          private_relative=bool(re.fullmatch(r'/(?:\.\./)+'+re.escape(expected[1:]),path)),
          starts_parent=path.startswith('/../'),target_slice=path.endswith('/'+expected.rsplit('/',1)[1]),
          parent_steps=path.split('/').count('..'),depth=len(path.split('/'))-1,root=path=='/')
 if o['fs']!='cgroup2' or not o['ro']:raise ValueError()
 libc=ctypes.CDLL(None,use_errno=True)
 flags=os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
 def below(fd,name,flags):
  how=(ctypes.c_ulonglong*3)(flags,0,15)
  result=libc.syscall(437,fd,name.encode(),ctypes.byref(how),ctypes.sizeof(how))
  if result<0:raise OSError(ctypes.get_errno(),'openat2')
  return result
 o['stage']='base'
 base=os.open('/host/cgroup',flags)
 o['stage']='parent'
 parent=below(base,'.',flags)
 o['stage']='child'
 child=below(parent,'cri-containerd-'+os.environ['CID'][13:]+'.scope',flags)
 o['inodes_distinct']=os.fstat(parent).st_ino!=os.fstat(child).st_ino
 o['stage']='events'
 events=below(child,'cgroup.events',os.O_NOFOLLOW|os.O_CLOEXEC)
 o['populated']=b'populated 1' in os.read(events,4096).splitlines()
 o['stage']='done'
except Exception as e:
 o.update(error=type(e).__name__,errno=getattr(e,'errno',None))
print(json.dumps(o))
PY
)
spec=$(jq -nc --arg name "$name" --arg run "$run" --arg node "$node" --arg boot "$boot" --arg cid "$cid" --arg path "$path" --arg image "$img" --arg code "$code" '
 {apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:"trg31-system",labels:{"trg32.io/pilot":$run}},spec:{
 restartPolicy:"Never",activeDeadlineSeconds:65,automountServiceAccountToken:false,enableServiceLinks:false,
 nodeSelector:{"kubernetes.io/hostname":$node},securityContext:{seccompProfile:{type:"RuntimeDefault"}},
 containers:[{name:"cgcheck",image:$image,imagePullPolicy:"IfNotPresent",command:["python3","-I","-B","-c",$code],
 env:[{name:"BOOT",value:$boot},{name:"CID",value:$cid},{name:"BOUND",value:$path}],securityContext:{runAsUser:0,runAsNonRoot:false,readOnlyRootFilesystem:true,
 allowPrivilegeEscalation:false,capabilities:{drop:["ALL"]}},resources:{limits:{cpu:"100m",memory:"64Mi"},requests:{cpu:"10m",memory:"16Mi"}},
 volumeMounts:[{name:"cg",mountPath:"/host/cgroup",readOnly:true}]}],
 volumes:[{name:"cg",hostPath:{path:$path,type:"Directory"}}]}}')
puid=$(sys create -f - -o json <<<"$spec"|jq -er '.metadata.uid')
[[ $puid =~ ^[0-9a-f-]{36}$ ]]
for _ in {1..25};do
 live=$(sys get pod "$name" -o json)
 phase=$(jq -er --arg uid "$puid" 'select(.metadata.uid==$uid and .metadata.deletionTimestamp==null)|.status.phase' <<<"$live")
 if [[ $phase == Succeeded || $phase == Failed ]];then break;fi
 sleep 1
done
[[ $phase == Succeeded ]]
jq -e --arg uid "$puid" --arg image "$img" --arg node "$node" --argjson expect "$spec" '
 .metadata.uid==$uid and .spec.nodeName==$node and .spec.automountServiceAccountToken==false and
 ((.spec.initContainers//[])|length)==0 and ((.spec.ephemeralContainers//[])|length)==0 and (.spec.containers|length)==1 and
 .spec.volumes==$expect.spec.volumes and .spec.containers[0].volumeMounts==$expect.spec.containers[0].volumeMounts and
 .spec.containers[0].securityContext==$expect.spec.containers[0].securityContext and .spec.containers[0].command==$expect.spec.containers[0].command and
 .spec.containers[0].image==$image and .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($image|split("@")|last)' <<<"$live" >/dev/null
result=$(sys logs "$name" -c cgcheck |jq -cse 'select(length==1)|.[0]|select(.version=="cg-readonly-v1")')
scope
live_agent
[[ $(target) == "$first" && $(sys get pod "$name" -o jsonpath='{.metadata.uid}') == "$puid" ]]
jq -nc --argjson bound "$first" --arg run "$run" --arg uid "$uid" --arg audit "$puid" --arg boot "$boot" --arg image "$img" --argjson probe "$result" '
 {qualifies:false,bound:$bound,run:$run,pod:$uid,audit_uid:$audit,boot:$boot,image:$image,probe:$probe,purpose:"read-only-cgroup-diagnostic"}'

