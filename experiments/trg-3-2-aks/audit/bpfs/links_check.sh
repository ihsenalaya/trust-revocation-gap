#!/usr/bin/env bash
# Strictly C21/C22. A separately attested read-only mount of a single run, never the bpffs root.
set -euo pipefail
shopt -s inherit_errexit
umask 077
cfg=bpfs-scope.json
k(){ kubectl --request-timeout=12s "$@"; }
sys(){ k -n trg31-system "$@"; }
test "$(sha256sum links.py | cut -d' ' -f1)" = "$(jq -er .code "$cfg")"
img=$(jq -er '.image' "$cfg")
[[ $img =~ ^[a-z0-9]{5,50}\.azurecr\.io/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824$ ]]
id=$(jq -er .id "$cfg")
[[ $id =~ ^r[0-9]{2}$ ]]
run=$(jq -er .run "$cfg")
phase=$(jq -er .phase "$cfg")
[[ $run =~ ^trg32-pilot-c-2[12]$ && ( $phase == before || $phase == after ) ]]
node=$(jq -er .node "$cfg")
boot=$(jq -er .boot "$cfg")
scope(){
  test "$(k get ns kube-system -o jsonpath='{.metadata.uid}')" = "$(jq -er .cluster "$cfg")"
  test "$(k get ns trg31-system -o jsonpath='{.metadata.uid}')" = "$(jq -er .system "$cfg")"
  test "$(k get ns trg31-protected -o jsonpath='{.metadata.uid}')" = "$(jq -er .protected "$cfg")"
  k get node "$node" -o json |jq -e --slurpfile c "$cfg" '.metadata.uid==$c[0].nodeuid and
   .metadata.deletionTimestamp==null and .status.nodeInfo.bootID==$c[0].boot and .status.nodeInfo.architecture=="amd64"
   and .metadata.labels["kubernetes.io/hostname"]==$c[0].node and any(.status.conditions[];.type=="Ready" and .status=="True")' >/dev/null
  sys get cm "$run" -o json |jq -e --slurpfile c "$cfg" '.metadata.uid==$c[0].journal and .metadata.deletionTimestamp==null' >/dev/null
  sys get pod "$run-retire" -o json |jq -ec --slurpfile c "$cfg" '
   select(.metadata.labels["trg32.io/pilot"]==$c[0].run and .metadata.deletionTimestamp==null and
     .spec.nodeName==$c[0].node and .spec.serviceAccountName=="retire" and (.spec.containers|length)==1 and
     .spec.containers[0].args==["hold"] and .spec.containers[0].image==$c[0].agent and
     (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].agent|split("@")|last) and
     .status.containerStatuses[0].restartCount==0 and
     (.status.containerStatuses[0].state.running!=null or
      ($c[0].phase=="after" and .metadata.uid==$c[0].expected.holder and
       ([.spec.containers[0].env[] |select(.name=="TRG32_TARGET_POD_UID").value]==[$c[0].expected.uid]) and
       .status.phase=="Failed" and .status.reason=="DeadlineExceeded" and
       .status.containerStatuses[0].state.terminated.finishedAt!=null)) and
     any(.spec.volumes[];.name=="pins" and .hostPath.path==("/sys/fs/bpf/"+$c[0].run))) |
    {holder:.metadata.uid,uid:([.spec.containers[0].env[]|select(.name=="TRG32_TARGET_POD_UID").value]|select(length==1)|.[0])}'
}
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
holder=$(scope)
uid=$(jq -er .uid <<<"$holder")
[[ $uid =~ ^[0-9a-f-]{36}$ ]]
name=trg32-links-$id
spec=$(jq -nc --arg name "$name" --arg img "$img" --arg node "$node" --arg boot "$boot" --rawfile code links.py \
    --arg uid "$uid" --arg run "$run" --slurpfile c "$cfg" '
    {apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:"trg31-system",labels:{"trg32.io/path-check":$name}},
      spec:{restartPolicy:"Never",activeDeadlineSeconds:75,terminationGracePeriodSeconds:2,
        automountServiceAccountToken:false,enableServiceLinks:false,serviceAccountName:"default",
        nodeName:$node,securityContext:{seccompProfile:{type:"RuntimeDefault"}},
        volumes:[{name:"pins",hostPath:{path:("/sys/fs/bpf/"+$run),type:"Directory"}}],
        containers:[{name:"audit",image:$img,imagePullPolicy:"IfNotPresent",command:["python3","-I","-B","-c",$code],
         env:[{name:"TRG_BOOT",value:$boot},{name:"PILOT",value:$run},{name:"TARGET",value:$uid},
              {name:"PHASE",value:$c[0].phase},{name:"ATA",value:$c[0].ata},
              {name:"WORKLOAD",value:$c[0].workload},{name:"PROBE",value:$c[0].probe}],
         securityContext:{runAsUser:0,runAsNonRoot:false,readOnlyRootFilesystem:true,allowPrivilegeEscalation:false,capabilities:{drop:["ALL"],add:["BPF"]}},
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

  body=$(sys logs "$name" -c audit | jq -cse 'select(length==1)|.[0]|select(.identity==true and .samples==2 and .readonly==true)')
  retire
  [[ $(scope) == "$holder" ]]
  jq -nc --argjson p "$body" --argjson h "$holder" --slurpfile c "$cfg" '{probe:$p,holder:$h,code:$c[0].code,pod_removed:true}'
  echo links-complete
