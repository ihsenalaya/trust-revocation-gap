#!/bin/bash
# Single linked leaf experiment. No cluster role, webhook, host mount or changes to nodes.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=$1;leaf=$2;action=$3
[[ $action == execute || $action == dry ]]
run=$(jq -er .run "$cfg")
node=$(jq -er .node "$cfg")
ns=$(jq -er .ns "$cfg")
sys=$(jq -er .sys "$cfg")
dep=$(jq -er .target "$cfg")
ata=$(jq -er .ata "$cfg")
policy=$(jq -er .policy "$cfg")
img=$(jq -er .leaf "$cfg")
[[ $run =~ ^trg32-link-[au]-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $img =~ ^[a-z0-9]+\.azurecr\.io/trg/d32-link@sha256:[0-9a-f]{64}$ ]]
[[ $ns =~ ^trg31-hc-[au]$ && $sys =~ ^trg31-hc-[au]$ && $sys != "$ns" && $run == "trg32-link-${ns: -1}-"* ]]
[[ $dep == "$run-target" && $ata == "$run-ata" && $policy == "trustgap-quarantine-$dep" ]]
for id in "$KUBE_SYSTEM_UID" "$NS_UID" "$JOURNAL_NS_UID" "$NODE_UID" "$BOOT_ID";do [[ $id =~ ^[0-9a-f-]{36}$ ]];done
k(){ kubectl --request-timeout=8s "$@"; }
pro(){ k -n "$ns" "$@"; }
sys(){ k -n "$sys" "$@"; }
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]] || return 1
 [[ $(k get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$NS_UID" ]] || return 1
 [[ $(k get namespace "$sys" -o jsonpath='{.metadata.uid}') == "$JOURNAL_NS_UID" ]] || return 1
 k get node "$node" -o json|jq -e --arg b "$BOOT_ID" --arg n "$node" --arg u "$NODE_UID" '
 .metadata.uid==$u and .metadata.labels["kubernetes.io/hostname"]==$n and .status.nodeInfo.bootID==$b and
 .status.nodeInfo.architecture=="amd64" and .status.nodeInfo.operatingSystem=="linux" and
 (.status.nodeInfo.containerRuntimeVersion|startswith("containerd://"))' >/dev/null || return 1
 k get node "$node" -o json|jq -e '
 any(.status.conditions[];.type=="Ready" and .status=="True") and
 all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
}
scope
leaf_ns_uid=$NS_UID
if [[ $ns != trg31-hc-a ]];then leaf_ns_uid=$JOURNAL_NS_UID;fi
jq -e --arg n "$node" --arg cl "$KUBE_SYSTEM_UID" --arg u "$NODE_UID" --arg boot "$BOOT_ID" --arg l "$leaf_ns_uid" '
 .qualified==true and .identity.scope_verified==true and .identity.ns=="trg31-hc-a" and
 .identity.ns_uid==$l and .identity.cluster==$cl and .identity.node_uid==$u and .identity.boot==$boot and
 .identity.restarts==0 and .identity.exit_code==0 and (.identity.runtime|test("^containerd://[a-f0-9]{64}$")) and
 .identity.worker==$n and .identity.phase=="Succeeded" and .identity.uid==.receipt.pod and
 (.identity.image|endswith("sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc")) and
 .receipt.stage=="attached_self_only" and .receipt.observed==true and .receipt.trg31_ingress==true and
 .receipt.trg31_egress==true and .receipt.self_cgroup>1 and
 .receipt.object_sha256=="e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd"' "$leaf" >/dev/null
vacant=$(pro get cm trustgap-controlled-evidence trg31-anchor trg31-decision --ignore-not-found -o name)
[[ -z $vacant ]] || { echo "protected names occupied" >&2;exit 4; }
for space in "$ns" "$sys";do
 k -n "$space" get pods -o json|jq -e --arg run "$run" '
 all(.items[]; ((.metadata.name|startswith($run+"-"))|not) and (.metadata.labels["trg32.io/link"]==null or
 (.status.phase=="Succeeded" or .status.phase=="Failed")))' >/dev/null
done
k -n trg-q1 get pods -o json|jq -e 'all(.items[]; (.status.phase=="Succeeded" or .status.phase=="Failed") or all(.spec.volumes[]?; .persistentVolumeClaim.claimName!="q1-evidence"))' >/dev/null
jq -e --arg ns "$ns" --arg sys "$sys" --arg run "$run" '
 all(.setup[],.control,.source,.witness,.client;
 (.metadata.namespace==$ns or .metadata.namespace==$sys) and .metadata.labels["trg32.io/link"]==$run and
 (.kind as $kind|["ConfigMap","Role","RoleBinding","Pod","ServiceAccount","Deployment","ArtifactTrustAssessment"]|index($kind)!=null))' "$cfg" >/dev/null
if [[ $action == dry ]];then
 jq -c '.setup[]' "$cfg"|while read -r line;do
   space=$(jq -er .metadata.namespace <<<"$line")
   k -n "$space" create --dry-run=server -f - -o name <<<"$line"
 done
 echo dry-only
 exit
fi
mkdir -m 700 -- "$run"
cp "$cfg" "$run/render.json"
cp "$leaf" "$run/leaf.json"
keys=$(mktemp -d)
stage=setup
tgt=''
identity(){
 local space=$1 name=$2 role=$3
 k -n "$space" get pod "$name" -o json |jq -ce --arg role "$role" --arg r "$run" --arg n "$node" '
 select(.metadata.labels["trg32.io/link"]==$r and .spec.nodeName==$n and .metadata.deletionTimestamp==null)|
 {role:$role,name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,owners:.metadata.ownerReferences,
 node:.spec.nodeName,namespace:.metadata.namespace,ip:.status.podIP,phase:.status.phase,
 token:.spec.automountServiceAccountToken,container:.status.containerStatuses[0],init:.status.initContainerStatuses[0],
 spec:{sa:.spec.serviceAccountName,security:.spec.securityContext,securityContainer:.spec.containers[0].securityContext,
 network:.spec.hostNetwork,pid:.spec.hostPID,ipc:.spec.hostIPC,containers:(.spec.containers|length),
 init:(.spec.initContainers//[]|length),hostPaths:[.spec.volumes[]?|select(.hostPath)]}}'
}
seal(){
 local rc=$? role space name con ok=false
 trap - EXIT
 set +e
 rm -f -- "$keys/source" "$keys/control" "$keys/key"
 rmdir -- "$keys"
 if scope;then
  ok=true
  for role in source control target witness client;do
   name="$run-$role";con=$role
   case "$role" in
     target) [[ -n $tgt ]] || continue;name=$tgt;con=app;space=$ns;;
     witness|client) space=$ns;;
     *) space=$sys;;
   esac
   if [[ $role != target ]] && ! jq -se --arg name "$name" 'any(.[];.kind=="Pod" and .name==$name)' "$run/created.jsonl" >/dev/null;then continue;fi
   if ! identity "$space" "$name" "$role" > "$run/$role.id.json";then rc=3;continue;fi
   if [[ -s $run/$role.start.json ]] && [[ $(jq -er .uid "$run/$role.start.json") != "$(jq -er .uid "$run/$role.id.json")" ]];then rc=3;continue;fi
   k -n "$space" logs "$name" -c "$con" > "$run/$role.log" || rc=3
  done
  pro get artifacttrustassessments.trust.trustgap.io "$ata" -o json|jq -c 'del(.metadata.managedFields)' > "$run/ata.json"
 fi
 jq -nc --arg stage "$stage" --argjson rc "$rc" --argjson ok "$ok" --arg ns "$NS_UID" --arg journal "$JOURNAL_NS_UID" --arg cl "$KUBE_SYSTEM_UID" --arg b "$BOOT_ID" --arg node "$NODE_UID" '
  {stage:$stage,exit:$rc,scope:$ok,namespace:$ns,journal_namespace:$journal,cluster:$cl,boot:$b,node:$node}' > "$run/status.json"
 (cd "$run" && for f in ./*.json ./*.jsonl ./*.log;do if [[ -f $f ]];then sha256sum "$f";fi;done > SHA256SUMS)
 # No gzip requirement. Never include a key, kubeconfig or Secret data in the bundle.
 # The bounded API relay stores only immutable, sequential slices of the private receipt.
 local bundle total sha ix off part name cmid
 bundle=$(tar cf - -- "$run"|base64 -w0) || exit 5
 if (( ${#bundle}<=380000 ));then printf '%s\n' "$bundle";exit "$rc";fi
 [[ $ok == true ]] || { echo "identity changed: export withheld" >&2;exit 6; }
 total=$(((${#bundle}+319999)/320000))
 sha=$(printf '%s' "$bundle"|base64 -d |sha256sum) || exit 5
 sha=${sha%% *}
 [[ $sha =~ ^[0-9a-f]{64}$ && $total -le 8 ]] || exit 5
 for ((ix=0;ix<total;ix++));do
   off=$((ix*320000))
   part=${bundle:off:320000}
   name=$run-archive-$ix
   cmid=$(printf '%s' "$part"|jq -Rsc --arg n "$name" --arg s "$sys" --arg r "$run" --arg h "$sha" --argjson i "$ix" --argjson t "$total" '
    {apiVersion:"v1",kind:"ConfigMap",immutable:true,metadata:{name:$n,namespace:$s,
      labels:{"trg32.io/link":$r},annotations:{"trg32.io/archive-sha256":$h,"trg32.io/part":($i|tostring),"trg32.io/parts":($t|tostring)}},data:{part:.}}'|
    sys create -f - -o json|jq -er --arg n "$name" --arg s "$sys" --arg h "$sha" '
    select(.metadata.name==$n and .metadata.namespace==$s and .immutable==true and
           .metadata.annotations["trg32.io/archive-sha256"]==$h)|.metadata.uid') || exit 6
   jq -nc --arg n "$name" --arg s "$sys" --arg u "$cmid" --arg h "$sha" --argjson i "$ix" --argjson t "$total" '
    {kind:"trg32-private-tar",name:$n,namespace:$s,uid:$u,sha256:$h,index:$i,parts:$t}'
 done
 exit "$rc"
}
trap seal EXIT
created(){
 local space=$1
 k -n "$space" create -f - -o json |jq -ce --arg run "$run" --arg ns "$space" '
 select(.metadata.namespace==$ns and .metadata.labels["trg32.io/link"]==$run and (.metadata.uid|length)==36)|
 {kind:.kind,name:.metadata.name,ns:.metadata.namespace,uid:.metadata.uid,rv:.metadata.resourceVersion}' >> "$run/created.jsonl"
}
cm(){
 jq -c --arg name "$2" --arg run "$run" --arg ns "$1" '
 {apiVersion:"v1",kind:"ConfigMap",metadata:{name:$name,namespace:$ns,labels:{"trg32.io/link":$run}},immutable:true,data:.}' |created "$1"
}
jq -c '.setup[]' "$cfg"|while read -r line;do
 space=$(jq -er .metadata.namespace <<<"$line")
 created "$space" <<<"$line"
done
finduid(){ jq -ser --arg k "$1" --arg n "$2" '[.[]|select(.kind==$k and .name==$n)]|select(length==1)|.[0].uid' "$run/created.jsonl"; }
assessment=$(finduid ArtifactTrustAssessment "$ata")
workload=$(finduid Deployment "$dep")
journal=$(finduid ConfigMap "$run")
secret(){
 local r=$1 pub
 openssl genpkey -algorithm ED25519 -out "$keys/key"
 pub=$(openssl pkey -in "$keys/key" -pubout -outform DER|tail -c 32|base64 -w0)
 openssl pkey -in "$keys/key" -outform DER|tail -c 32 > "$keys/$r"
 k -n "$sys" create secret generic "$run-$r" --from-file=seed="$keys/$r" --dry-run=client -o json |
 jq -c --arg ns "$sys" --arg run "$run" '.metadata.namespace=$ns|.metadata.labels={"trg32.io/link":$run}|.immutable=true' | created "$sys"
 printf '%s' "$pub"
}
source_key=$(secret source)
decision_key=$(secret control)
[[ $source_key != "$decision_key" && ${#source_key} == 44 && ${#decision_key} == 44 ]]
envJSON=$(jq -nc --arg ns "$ns" --arg sys "$sys" --arg r "$run" --arg dep "$dep" --arg ata "$ata" --arg img "$img" \
 --arg cluster "$KUBE_SYSTEM_UID" --arg nsuid "$NS_UID" --arg ju "$journal" --arg au "$assessment" --arg du "$workload" \
 --arg sk "$source_key" --arg dk "$decision_key" '
 {TRG31_NAMESPACE:$ns,TRG31_BACKEND:"C",TRG31_CILIUM:"0",TRG31_WORKLOAD:$dep,TRG31_ASSESSMENT:$ata,TRG31_IMAGE:$img,
 TRG32_CLUSTER_UID:$cluster,TRG32_NAMESPACE_UID:$nsuid,TRG32_JOURNAL_NAME:$r,TRG32_JOURNAL_NAMESPACE:$sys,TRG32_JOURNAL_UID:$ju,
 TRG32_PUBLIC_KEY_B64:$dk,TRG32_SOURCE_KEY_B64:$sk,TRG32_ASSESSMENT_UID:$au,TRG32_WORKLOAD_UID:$du}')
printf '%s\n' "$envJSON" > "$run/scope.json"
cm "$sys" "$run-scope" <<<"$envJSON"
jq -c .source "$cfg"|created "$sys"
waitpod(){
 local space=$1 name=$2 role=$3 expected=$4
 kubectl -n "$space" wait --for=condition=Ready "pod/$name" --timeout=45s >&2
 identity "$space" "$name" "$role"|jq -ce --arg image "$expected" --arg role "$role" '
 select(.container.ready==true and .container.restartCount==0 and
 (.container.containerID|test("^containerd://[a-f0-9]{64}$")) and
 (.container.imageID|split("@")|last)==($image|split("@")|last) and
 .spec.containers==1 and (.spec.hostPaths|length)==0 and .spec.network!=true and .spec.pid!=true and .spec.ipc!=true and
 .token==($role=="control") and .spec.securityContainer.privileged==false and .spec.securityContainer.allowPrivilegeEscalation==false and
 (.spec.securityContainer.capabilities.drop==["ALL"]) and
 ((.spec.securityContainer.capabilities.add//[]|sort)==(if $role=="target" then ["BPF","NET_ADMIN"] else [] end)))' > "$run/$role.start.json"
}
control=$(jq -er .controlImage "$cfg")
stage=source
waitpod "$sys" "$run-source" source "$control"
ip=$(jq -er .ip "$run/source.start.json")
[[ $ip =~ ^[0-9.]+$ ]]
jq -nc --arg ip "$ip" --arg key "$source_key" '{baseURL:("http://"+$ip+":8080"),trustedPublicKeyB64:$key}' |cm "$ns" trustgap-controlled-evidence
issue(){ sys exec "$run-source" -c source -- /admission32 issue "$1" >&2; }
issue trusted
jq -c .control "$cfg"|created "$sys"
stage=control
waitpod "$sys" "$run-control" control "$control"
await_state(){
 local state=$1 sec=$2 end doc a b anchor channel
 end=$((SECONDS+sec))
 while ((SECONDS < end));do
   a=$(sys get cm "$run" -o json)
   if ! jq -e --arg s "$state" --arg u "$journal" '
    .metadata.uid==$u and .metadata.deletionTimestamp==null and .data.record!=null and
    (.data.record|fromjson|.State==$s)' <<<"$a" >/dev/null;then sleep .12;continue;fi
   anchor=$(pro get cm trg31-anchor -o json --ignore-not-found)
   channel=$(pro get cm trg31-decision -o json --ignore-not-found)
   if [[ -z $anchor || -z $channel ]];then sleep .12;continue;fi
   b=$(sys get cm "$run" -o json)
   doc=$(jq -nc --argjson a "$a" --argjson b "$b" --argjson root "$anchor" --argjson d "$channel" \
    --arg ata "$assessment" --arg dep "$workload" --arg image "$img" --arg state "$state" '
     ($a.data.record|fromjson) as $r |
     select($a.metadata.uid==$b.metadata.uid and $a.metadata.resourceVersion==$b.metadata.resourceVersion and
       $a.data==$b.data and $root.data.record==$a.data.record and $r.Binding.AssessmentUID==$ata and
       $r.Binding.WorkloadUID==$dep and $r.Binding.Image==$image and $r.Binding.Backend=="C" and
       $d.data.assessmentUID==$ata and $d.data.workloadUID==$dep and $d.data.image==$image and $d.data.state==$state and
       $d.data.generation==($r.Generation|tostring) and $d.data.operational=="applied")|
     {UID:$a.metadata.uid,RV:$a.metadata.resourceVersion,Again:$b.metadata.resourceVersion,
      AnchorUID:$root.metadata.uid,Anchor:$root.data.record,Data:$a.data,channel:$d.data,channelUID:$d.metadata.uid}')
   if [[ -n $doc ]];then echo "$doc";return;fi
   sleep .1
 done
 echo "no verified $state channel" >&2
 return 1
}
await_state TRUSTED 20 > "$run/open.json"
stage=witness
base=$(jq -nc --arg boot "$BOOT_ID" --arg n "$NODE_UID" --arg u "$NS_UID" '{BOOT_ID:$boot,NS_UID:$u,NODE_UID:$n}')
peer(){
 jq -c --arg role "$1" --argjson vals "$2" '.[$role]|.spec.containers[0].env+=($vals|to_entries|map({name:.key,value:.value}))' "$cfg"|created "$ns"
}
peer witness "$base"
waitpod "$ns" "$run-witness" witness "$img"
base=$(jq -c --slurpfile w "$run/witness.start.json" '.+{WITNESS_IP:$w[0].ip,WITNESS_UID:$w[0].uid}' <<<"$base")
jq -c --argjson scope "$envJSON" '.+$scope' <<<"$base"|cm "$ns" "$run-scope"
stage=target
patch=$(pro get deployment "$dep" -o json |jq -ce --arg w "$workload" '
 select(.metadata.uid==$w and .spec.replicas==0 and .metadata.deletionTimestamp==null)|
 [{op:"test",path:"/metadata/uid",value:$w},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
 {op:"test",path:"/spec/replicas",value:0},{op:"replace",path:"/spec/replicas",value:1}]')
pro patch deployment "$dep" --type=json -p "$patch" -o name >&2
for _ in {1..32};do
 tgt=$(pro get pods -l "trg31.io/target=$dep" -o json|jq -r 'if (.items|length)==0 then "" elif (.items|length)==1 then .items[0].metadata.name else error("duplicate") end')
 if [[ -n $tgt ]];then break;fi
 sleep .4
done
[[ $tgt == "$dep-"* ]]
waitpod "$ns" "$tgt" target "$img"
jq -e --arg i "$img" '.init.name=="trg31-gate" and .init.restartCount==0 and .init.state.running!=null and
 (.init.imageID|split("@")|last)==($i|split("@")|last) and .spec.init==1' "$run/target.start.json" >/dev/null
read -r rs rsuid < <(jq -er '.owners|select(length==1 and .[0].kind=="ReplicaSet" and .[0].controller==true)|.[0]|.name+" "+.uid' "$run/target.start.json")
pro get rs "$rs" -o json | jq -ce --arg du "$workload" --arg r "$rsuid" '
 select(.metadata.uid==$r and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences|length)==1 and .metadata.ownerReferences[0].uid==$du and .metadata.ownerReferences[0].controller==true)|
 {uid:.metadata.uid,parent:.metadata.ownerReferences[0]}' > "$run/rs.json"
has(){
 local event=$1
 for _ in {1..65};do
  if pro logs "$tgt" -c app|jq -se --arg event "$event" 'any(.[];.event==$event or (.event=="apply" and .state==$event))' >/dev/null;then return;fi
  sleep .2
 done
 echo "missing $event" >&2;return 3
}
has guard
base=$(jq -c --slurpfile t "$run/target.start.json" '.+{TARGET_IP:$t[0].ip,TARGET_UID:$t[0].uid}' <<<"$base")
stage=client
peer client "$base"
waitpod "$ns" "$run-client" client "$img"
deliver(){
 local index=$1 state=$2 doc
 doc=$(await_state "$state" 12)
 echo "$doc" > "$run/step$index.json"
 jq -c --slurpfile t "$run/target.start.json" 'del(.channel,.channelUID)+{TargetUID:$t[0].uid,ContainerID:$t[0].container.containerID}' <<<"$doc" |
 pro exec -i "$tgt" -c trg31-gate -- /link publish
}
stage=trusted
deliver 0 TRUSTED
has start
sleep 2.5
stage=withdrawal
issue revoked
deliver 1 REVOKED
has REVOKED
pro get networkpolicy "$policy" -o json|jq -ce --arg d "$dep" --arg a "$assessment" '
 select(.spec.podSelector.matchLabels=={"trg31.io/target":$d} and
 (.spec.policyTypes|sort)==["Egress","Ingress"] and (.spec.egress//[]|length)==0 and (.spec.ingress//[]|length)==0 and
 .metadata.ownerReferences[0].uid==$a)|del(.metadata.managedFields)' > "$run/np.json"
sleep 4
stage=restoration
issue trusted
deliver 2 TRUSTED
np=$(pro get networkpolicy "$policy" --ignore-not-found -o name)
[[ -z $np ]]
stage=capture
has sealed
scope
stage=collected
