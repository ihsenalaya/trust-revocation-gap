#!/usr/bin/env bash
# C01..22 only. Each Pod can see only a read-only mount. No BPF operations.
set -euo pipefail
umask 077
cfg=bpfs-scope.json
k(){ kubectl --request-timeout=12s "$@"; }
sys(){ k -n trg31-system "$@"; }
test "$(sha256sum bpfs_read.py | cut -d' ' -f1)" = "$(jq -er .code "$cfg")"
img=$(jq -er '.image' "$cfg")
[[ $img =~ ^[a-z0-9]{5,50}\.azurecr\.io/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824$ ]]
id=$(jq -er .id "$cfg")
[[ $id =~ ^r[0-9]{2}$ ]]
scope(){
  test "$(k get ns kube-system -o jsonpath='{.metadata.uid}')" = "$(jq -er .cluster "$cfg")"
  test "$(k get ns trg31-system -o jsonpath='{.metadata.uid}')" = "$(jq -er .system "$cfg")"
  k get nodes -o json | jq -e --slurpfile c "$cfg" '
    (.items|length)==2 and
    ([$c[0].nodes[].boot]|unique|length)==2 and
    all(.items[]; . as $n | .metadata.deletionTimestamp==null and .status.nodeInfo.operatingSystem=="linux"
      and .status.nodeInfo.architecture=="amd64" and .metadata.labels["kubernetes.io/hostname"]==.metadata.name
      and any(.status.conditions[]; .type=="Ready" and .status=="True")
      and any($c[0].nodes[]; .n==$n.metadata.name and .uid==$n.metadata.uid and .boot==$n.status.nodeInfo.bootID))' >/dev/null
}
vacant(){ sys get pods -o json | jq -e '.items|length==0' >/dev/null; }
verify(){
  jq -e --argjson spec "$spec" --arg name "$name" '
    .metadata.name==$name and .metadata.namespace=="trg31-system" and .metadata.deletionTimestamp==null and
    (.metadata.ownerReferences//[] | length)==0 and .metadata.labels["trg32.io/path-check"]==$name and
    (.spec as $s|$s.automountServiceAccountToken==false and $s.restartPolicy=="Never" and
      $s.nodeName==$spec.spec.nodeName and $s.serviceAccountName=="default" and $s.volumes==$spec.spec.volumes and
      $s.activeDeadlineSeconds==75 and $s.securityContext.seccompProfile.type=="RuntimeDefault" and
      (($s.hostPID//false) or ($s.hostNetwork//false) or ($s.hostIPC//false)|not) and
      ($s.initContainers//[]|length)==0 and ($s.ephemeralContainers//[]|length)==0 and ($s.containers|length)==1 and
      ($s.containers[0] | .image==$spec.spec.containers[0].image and
        .name=="audit" and .command==$spec.spec.containers[0].command and (.args//[]|length)==0 and
        .env==$spec.spec.containers[0].env and (.envFrom//[]|length)==0 and
        .securityContext==$spec.spec.containers[0].securityContext and
        .volumeMounts==$spec.spec.containers[0].volumeMounts))' >/dev/null
}
retire(){
  if [[ -z $pod ]];then return;fi
  obj=$(sys get pod "$name" -o json)
  verify <<<"$obj"
  jq -ce --arg uid "$pod" 'select(.metadata.uid==$uid)|.metadata|{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid,resourceVersion}}' <<<"$obj" |
    k delete --raw="/api/v1/namespaces/trg31-system/pods/$name" -f - >/dev/null
  sys wait --for=delete "pod/$name" --timeout=30s >/dev/null
  pod=""
}
pod=""
trap retire EXIT
scope
for i in 0 1; do
  vacant
  name=trg32-path-check-$id-$i
  node=$(jq -er --argjson i "$i" '.nodes[$i].n' "$cfg")
  boot=$(jq -er --argjson i "$i" '.nodes[$i].boot' "$cfg")
  spec=$(jq -nc --arg name "$name" --arg img "$img" --arg node "$node" --arg boot "$boot" --rawfile code bpfs_read.py '
    {apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:"trg31-system",labels:{"trg32.io/path-check":$name}},
      spec:{restartPolicy:"Never",activeDeadlineSeconds:75,terminationGracePeriodSeconds:2,
        automountServiceAccountToken:false,enableServiceLinks:false,serviceAccountName:"default",
        nodeName:$node,securityContext:{seccompProfile:{type:"RuntimeDefault"}},
        volumes:[{name:"pins",hostPath:{path:"/sys/fs/bpf",type:"Directory"}}],
        containers:[{name:"audit",image:$img,imagePullPolicy:"IfNotPresent",command:["python3","-I","-B","-c",$code],
         env:[{name:"TRG_BOOT",value:$boot}],
         securityContext:{runAsUser:0,runAsNonRoot:false,readOnlyRootFilesystem:true,allowPrivilegeEscalation:false,capabilities:{drop:["ALL"]}},
         resources:{limits:{cpu:"100m",memory:"64Mi"},requests:{cpu:"10m",memory:"16Mi"}},
         volumeMounts:[{name:"pins",mountPath:"/trg-read-only",readOnly:true,recursiveReadOnly:"Enabled"}]}]}}')
  sys create -f - --dry-run=server -o json <<<"$spec"|verify
  obj=$(sys create -f - -o json <<<"$spec")
  pod=$(jq -er '.metadata.uid|select(test("^[a-f0-9-]{36}$"))' <<<"$obj")
  verify <<<"$obj"
  for j in {1..34}; do
    obj=$(sys get pod "$name" -o json)
    phase=$(jq -er --arg uid "$pod" 'select(.metadata.uid==$uid)|.status.phase' <<<"$obj")
    if [[ $phase == Succeeded || $phase == Failed ]]; then break;fi
    sleep 2
  done
  verify <<<"$obj"
  if [[ $phase != Succeeded ]]; then
    jq -c '{phase:.status.phase,why:.status.reason,waiting:.status.containerStatuses[0].state.waiting.reason}' <<<"$obj" >&2
    sys logs "$name" -c audit 2>/dev/null|jq -c '{error,errno}' >&2 || true
    exit 2
  fi
  jq -e --arg img "$img" '(.status.containerStatuses|length)==1 and
    (.status.containerStatuses[0]|.restartCount==0 and .state.terminated.exitCode==0 and
    (.imageID|split("@")|last)==($img|split("@")|last))' <<<"$obj" >/dev/null
  body=$(sys logs "$name" -c audit | jq -cse 'select(length==1)|.[0]|select(.version=="trg-bpffs-read-1" and .paths==22 and .stable and .boot_checked and .readonly and .fs=="bpf" and .samples==2 and (.present|length)+.absent==22)')
  retire
  vacant
  jq -nc --argjson i "$i" --argjson p "$body" --slurpfile c "$cfg" '
   {node:$i,boot_changed:([$c[0].old[]|.boot]|index($c[0].nodes[$i].boot)==null),
    same_node_uid:any($c[0].old[];.uid==$c[0].nodes[$i].uid),
    same_node_name:any($c[0].old[];.n==$c[0].nodes[$i].n),
    image:($c[0].image|split("@")|last),code:$c[0].code,probe:$p,pod_removed:true}'
done
scope
vacant
echo bpfs-complete
