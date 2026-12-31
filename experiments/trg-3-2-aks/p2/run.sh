#!/bin/bash
# Single private experiment. No external traffic, token, service, role or persistent volume.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=$1; action=$2
[[ $action == dry || $action == execute ]]
[[ $CFG_SHA256 =~ ^[0-9a-f]{64}$ && $(sha256sum "$cfg"|cut -d' ' -f1) == "$CFG_SHA256" ]]
run=$(jq -er .run "$cfg")
node=$(jq -er .node "$cfg")
img=$(jq -er .image "$cfg")
ns=trg31-hc-a
cs=trg31-hc-u
policy="$run-deny"
key=trg32.io/http-run
[[ $run =~ ^trg32-p2-[0-9]{2}$ && $node =~ ^aks-[0-9a-z-]+$ && $img =~ ^[a-z0-9]+\.azurecr\.io/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824$ ]]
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
jq -e --arg ns "$ns" --arg cs "$cs" --arg r "$run" --arg i "$img" --arg n "$node" '
 .schema=="trg.p2.intervention/1" and .ns==$ns and .client_ns==$cs and
 .policy.metadata=={namespace:$ns,name:($r+"-deny"),labels:{"trg32.io/http-run":$r}} and
 .policy.kind=="NetworkPolicy" and .policy.spec=={policyTypes:["Ingress"],podSelector:{matchLabels:{"trg32.io/http-run":$r,"trg32.io/http-role":"target"}}} and
 (.pods|keys)==["client","target","witness"] and
 all(.pods|to_entries[]; .key as $role|.value|
   .metadata.labels=={"trg32.io/http-run":$r,"trg32.io/http-role":$role} and
   .metadata.namespace==(if $role=="client" then $cs else $ns end) and .metadata.name==($r+"-"+$role) and
   .kind=="Pod" and .spec.containers[0].image==$i and .spec.nodeSelector["kubernetes.io/hostname"]==$n and
   .spec.automountServiceAccountToken==false and .spec.serviceAccountName=="workload")' "$cfg" >/dev/null

# K8s LabelSelector, including matchExpressions. Unsupported selector syntax fails closed.
base=/apis/networking.k8s.io/v1/namespaces
policies(){
 local space=$1
 k get --raw "$base/$space/networkpolicies" |jq -ce --arg s "$space" --arg r "$run" --slurpfile cf "$cfg" '
 def applies($l):
   ((keys-["matchLabels","matchExpressions"])|length==0) and
   (all((.matchLabels//{}|to_entries[]); $l[.key]==.value)) and
   all(.matchExpressions[]?; . as $e|$l[$e.key] as $v|
     if .operator=="In" then (.values|index($v)!=null)
     elif .operator=="NotIn" then (.values|index($v)==null)
     elif .operator=="Exists" then $v!=null
     elif .operator=="DoesNotExist" then $v==null else error("selector") end);
 [$cf[0].pods[]|select(.metadata.namespace==$s)|.metadata.labels] as $labels|
 select(.kind=="NetworkPolicyList" and (.metadata.continue//"")=="" and (.metadata.resourceVersion|length)>0)|
 {space:$s,rv:.metadata.resourceVersion,items:[.items[]|
   select(.metadata.namespace==$s)|.spec.podSelector as $selector|
   if (($selector|keys)-["matchLabels","matchExpressions"]|length)>0 then error("selector") else
   {uid:.metadata.uid,rv:.metadata.resourceVersion,name:.metadata.name,selector:$selector,
    applies:any($labels[];. as $l|$selector|applies($l))} end]|sort_by(.uid)}'
}
for space in "$ns" "$cs";do
 k -n "$space" get pods -o json |jq -e --arg r "$run" '
 all(.items[]; ((.metadata.name|startswith($r+"-"))|not) and .metadata.labels["trg32.io/http-run"]!=$r)' >/dev/null
 policies "$space" | jq -e --arg p "$policy" 'all(.items[];.applies==false and .name!=$p)' >/dev/null
done
if [[ $action == dry ]];then
 jq -c '.pods[],.policy' "$cfg"|while read -r line;do
   area=$(jq -er .metadata.namespace <<<"$line")
   k -n "$area" create --dry-run=server -f - -o name <<<"$line"
 done
 echo dry-only
 exit
fi
mkdir -m 700 -- "$run"
cp "$cfg" "$run/render.json"
stage=setup
area(){ if [[ $1 == client ]];then printf '%s' "$cs";else printf '%s' "$ns";fi; }
identity(){
 local who=$1 where
 where=$(area "$who")
 k -n "$where" get pod "$run-$who" -o json | jq -ce --arg role "$who" --arg r "$run" --arg n "$node" --arg i "$img" --arg space "$where" '
 select(.metadata.labels=={"trg32.io/http-run":$r,"trg32.io/http-role":$role} and .metadata.namespace==$space and
 .metadata.name==($r+"-"+$role) and .spec.nodeName==$n and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and .spec.automountServiceAccountToken==false and
 .spec.serviceAccountName=="workload" and .spec.restartPolicy=="Never" and .spec.securityContext.runAsNonRoot==true and
 .spec.hostNetwork!=true and .spec.hostPID!=true and .spec.hostIPC!=true and
 (.spec.containers|length)==1 and (.spec.initContainers//[]|length)==0 and
 (.spec.ephemeralContainers//[]|length)==0 and (.spec.volumes|length)==1 and .spec.volumes[0].emptyDir.medium=="Memory" and
 .spec.containers[0].image==$i and .spec.containers[0].securityContext.capabilities.drop==["ALL"] and
 .spec.containers[0].securityContext.allowPrivilegeEscalation==false and .spec.containers[0].securityContext.privileged!=true)|
 {role:$role,name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,labels:.metadata.labels,
 node:.spec.nodeName,namespace:.metadata.namespace,ip:.status.podIP,phase:.status.phase,
 token:.spec.automountServiceAccountToken,sa:.spec.serviceAccountName,container:.status.containerStatuses[0],
 args:.spec.containers[0].args}'
}
seal(){
 local rc=$? role where ok=false
 trap - EXIT
 set +e
 if scope;then
  ok=true
  for role in client target witness;do
   where=$(area "$role")
   [[ -s $run/$role.create.json ]] || continue
   if ! identity "$role" > "$run/$role.final.json";then rc=3;continue;fi
   if ! jq -e --slurpfile c "$run/$role.create.json" '.uid==$c[0].uid' "$run/$role.final.json" >/dev/null;then rc=3;continue;fi
   k -n "$where" logs "$run-$role" -c http > "$run/$role.log" || rc=3
  done
 else rc=4
 fi
 jq -nc --arg stage "$stage" --argjson rc "$rc" --argjson ok "$ok" --arg a "$NS_UID" --arg u "$JOURNAL_NS_UID" --arg cl "$KUBE_SYSTEM_UID" --arg b "$BOOT_ID" --arg n "$NODE_UID" --arg c "$CFG_SHA256" '
 {stage:$stage,exit:$rc,scope:$ok,namespace:$a,client_namespace:$u,cluster:$cl,boot:$b,node:$n,render_sha256:$c}' > "$run/status.json"
 (cd "$run" && for f in ./*.json ./*.jsonl ./*.log;do if [[ -f $f ]];then sha256sum "$f";fi;done > SHA256SUMS)
 local bundle
 bundle=$(tar cf - -- "$run"|base64 -w0) || exit 5
 if (( ${#bundle}>450*1024 ));then echo "private receipt exceeds transfer limit" >&2;exit 6;fi
 printf '%s\n' "$bundle";exit "$rc"
}
trap seal EXIT
inspect(){
 local moment=$1 active=$2 space items rv
 for space in "$ns" "$cs";do
   items=$(policies "$space")
   if [[ $moment == before ]];then
     jq -e --arg p "$policy" 'all(.items[];.applies==false and .name!=$p)' <<<"$items" >/dev/null
     echo "$items" > "$run/$space.base.json"
   fi
   jq -ce --arg stage "$moment" --arg name "$policy" --arg uid "$active" --arg ns "$ns" --slurpfile ref "$run/$space.base.json" '
     select([.items[]|select(.name!=$name)]==$ref[0].items)|
     [.items[]|select(.applies or .name==$name)] as $hits|
     select(if .space==$ns and $uid!="" then (($hits|length)==1 and $hits[0].uid==$uid and $hits[0].applies and $hits[0].name==$name) else ($hits==[]) end)|
     {stage:$stage,namespace:.space,rv:.rv,others:[.items[]|select(.name!=$name)|[.uid,.rv]],selected:$hits}' <<<"$items" >> "$run/policies.jsonl"
   k -n "$space" get pods -o json |jq -ce --arg moment "$moment" --arg run "$run" --arg n "$node" --arg ns "$ns" --arg a "$space" --slurpfile cfg "$cfg" '
     .items as $all|[.items[]|select(.metadata.labels["trg32.io/http-run"]==$run)|
       .metadata.labels["trg32.io/http-role"] as $role|
       select(.metadata.labels==$cfg[0].pods[$role].metadata.labels and .spec.nodeName==$n and .metadata.deletionTimestamp==null and
        .status.phase=="Running" and .status.containerStatuses[0].restartCount==0 and
        .status.containerStatuses[0].state.running!=null and .status.podIP!=null)|
       {name:.metadata.name,role:$role,uid:.metadata.uid,rv:.metadata.resourceVersion,ip:.status.podIP,
        container:.status.containerStatuses[0].containerID}] as $seen|
     select(($seen|length)==(if $a==$ns then 2 else 1 end) and
       ([$all[]|select(.metadata.labels["trg32.io/http-run"]==$run)]|length)==($seen|length) and
       all($seen[];.ip as $ip|([$all[]|select(.status.podIP==$ip and .status.phase=="Running")]|length)==1))|
     {stage:$moment,namespace:$a,seen:$seen}' >> "$run/peers.jsonl"
 done
}
start(){
 local who=$1 args=$2 where
 where=$(area "$who")
 jq -c --arg role "$who" --arg peers "$args" '.pods[$role]|.spec.containers[0].args[2]=$peers' "$cfg" |
 k -n "$where" create -f - -o json |jq -ce --arg r "$run" --arg w "$who" '
 select(.metadata.name==($r+"-"+$w) and .metadata.labels["trg32.io/http-run"]==$r and (.metadata.uid|length)==36)|
 {uid:.metadata.uid,name:.metadata.name,rv:.metadata.resourceVersion}' > "$run/$who.create.json"
}
ready(){
 local who=$1 where
 where=$(area "$who")
 k -n "$where" wait --for=condition=Ready --timeout=10s "pod/$run-$who" >/dev/null
 identity "$who" > "$run/$who.start.json"
 jq -e --arg i "$img" --slurpfile c "$run/$who.create.json" '
 .uid==$c[0].uid and .phase=="Running" and .container.restartCount==0 and .container.state.running!=null and
 (.container.imageID|split("@")|last)==($i|split("@")|last) and (.ip|test("^[0-9.]+$"))' "$run/$who.start.json" >/dev/null
 for _ in {1..18};do
   if k -n "$where" logs "$run-$who" -c http|jq -se 'any(.[];.[0]=="baseline")' >/dev/null;then return 0;fi
   sleep .45
 done
 return 3
}
mark(){
 local who=$1 tag=$2 where uid
 where=$(area "$who")
 uid=$(jq -er .uid "$run/$who.start.json")
 k -n "$where" exec "$run-$who" -c http -- python3 -I -B -c '
import os,sys,time,json
assert os.environ["SELF_UID"]==sys.argv[1]
def stamp():return [time.monotonic_ns(),time.time_ns(),time.monotonic_ns()]
t=stamp()
if sys.argv[2]=="stop":
 with open("/state/stop","xb") as f:f.write(b"ok")
print(json.dumps([sys.argv[2],sys.argv[1],t,stamp()],separators=(",",":")))' "$uid" "$tag" >> "$run/markers.jsonl"
}
watch(){
 local sp=$1 rv
 rv=$(jq -er .rv "$run/$sp.base.json")
 [[ $rv =~ ^[0-9]+$ ]]
 k get --raw "$base/$sp/networkpolicies?watch=true&resourceVersion=$rv&timeoutSeconds=3" |
 jq -c 'if .type=="ERROR" then error("gap") else
 {type:.type,ns:.object.metadata.namespace,name:.object.metadata.name,uid:.object.metadata.uid,rv:.object.metadata.resourceVersion,
  spec:.object.spec} end' > "$run/$sp.changes.jsonl"
}
stage=servers
start target '{}'
start witness '{}'
ready target
ready witness
peers=$(jq -nc --slurpfile t "$run/target.start.json" --slurpfile w "$run/witness.start.json" '
 {target:[$t[0].ip,$t[0].uid],witness:[$w[0].ip,$w[0].uid]}')
stage=client
start client "$peers"
ready client
stage=baseline
inspect before ""
stage=exposure
mark client create_begin
jq -c .policy "$cfg"|k -n "$ns" create -f - -o json |jq -ce 'del(.metadata.managedFields)' > "$run/create.json"
uid=$(jq -er --slurpfile c "$cfg" 'select(.metadata.name==$c[0].policy.metadata.name and .spec==$c[0].policy.spec)|.metadata.uid' "$run/create.json")
[[ $uid =~ ^[0-9a-f-]{36}$ ]]
mark client create_end
begin=$SECONDS
inspect active "$uid"
sleep 24
inspect middle "$uid"
if (( SECONDS-begin<61 ));then sleep "$((61-SECONDS+begin))";fi
stage=before-removal
inspect last "$uid"
scope
k -n "$ns" get networkpolicy "$policy" -o json|jq -ce 'del(.metadata.managedFields)' > "$run/reread.json"
jq -ce --slurpfile first "$run/create.json" --slurpfile cfg "$cfg" '
 select(.==$first[0] and .metadata.labels==$cfg[0].policy.metadata.labels and .metadata.deletionTimestamp==null and
  (.metadata.ownerReferences//[]|length)==0 and .spec==$cfg[0].policy.spec)|
 {apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:.metadata.uid,resourceVersion:.metadata.resourceVersion}}' "$run/reread.json" > "$run/delete.json"
stage=removal
mark client delete_begin
k delete --raw="$base/$ns/networkpolicies/$policy" -f - < "$run/delete.json" |
 jq -ce 'del(.metadata.managedFields)' > "$run/response.json"
missing=$(k -n "$ns" get networkpolicy "$policy" --ignore-not-found -o name)
[[ -z $missing ]]
mark client delete_end
stage=recovery
begin=$SECONDS
inspect after ""
if (( SECONDS-begin<16 ));then sleep "$((16-SECONDS+begin))";fi
inspect recovered ""
stage=stop
for role in client witness target;do
 mark "$role" stop
 if [[ $role == client ]];then sleep 1;fi
done
for role in client witness target;do
 k -n "$(area "$role")" wait --for=jsonpath='{.status.phase}'=Succeeded --timeout=10s "pod/$run-$role" >/dev/null
done
stage=watch
watch "$ns"
watch "$cs"
stage=collected
