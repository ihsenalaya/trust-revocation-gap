#!/bin/bash
# Single on-node 3.2 quarantine pilot. Requires the successful receipt from start.sh.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
cfg=settings.json;inv=inventory.json
for f in settings.json inventory.json agent-created.jsonl status.json source.json target.json guard.json plan.py;do [[ -s $f && ! -L $f ]];done
run=$(jq -er 'select(.backend=="C" and .placement=="intra" and .action=="quarantine")|.run' "$cfg")
node=$(jq -er '.nodes[0]' "$cfg")
[[ $run =~ ^trg32-pilot-c-[0-9][0-9]$ && $node =~ ^aks-[a-z0-9-]+$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" --slurpfile c "$cfg" '.run==$r and .cluster_uid==$cl and .nodes==$c[0].nodes' "$inv" >/dev/null
jq -e --arg run "$run" '.run==$run and .exit==0 and .stage=="activated"' status.json >/dev/null
k(){ kubectl --request-timeout=8s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
stage=scope
work=$(mktemp -d)
exec 3>&1
record(){
 local rc=$?
 trap - EXIT
 set +e
 jq -nc --arg run "$run" --arg stage "$stage" --argjson rc "$rc" '{run:$run,stage:$stage,exit:$rc}' > "$work/driver.json"
 tar cf - -C "$work" .|base64 -w0 >&3
 echo >&3
 exit "$rc"
}
trap record EXIT
scope(){
 [[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
 for ns in system protected controls;do
   case $ns in protected) key=namespace;;*) key=$ns;;esac
   k get namespace "trg31-$ns" -o json|jq -e --arg r "$run" --arg key "$key" --slurpfile i "$inv" '
   .metadata.uid==$i[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]==$r and
   ($key!="namespace" or (.metadata.labels|.["kubernetes.io/metadata.name"]=="trg31-protected" and
    .["kubernetes.azure.com/managedby"]!="aks" and .["control-plane"]!="true")) and
   .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
 done
 k get node "$node" -o json|jq -e --slurpfile i "$inv" '
   .metadata.uid==$i[0].node_uids[0] and .metadata.labels["kubernetes.io/hostname"]==$i[0].nodes[0] and
   .status.nodeInfo.bootID==$i[0].boots[0] and .metadata.deletionTimestamp==null and
   any(.status.conditions[];.type=="Ready" and .status=="True") and all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
 k get validatingwebhookconfiguration trg31-guard -o json|jq -e --slurpfile g guard.json --slurpfile c "$cfg" '
 .metadata.uid==$g[0].uid and .metadata.resourceVersion==$g[0].rv and .metadata.deletionTimestamp==null and
 .metadata.labels["trg32.io/pilot"]==$c[0].run and (.webhooks|length)==1 and
 (.webhooks[0]|.name=="guard.trg31.io" and .failurePolicy=="Fail" and .clientConfig.caBundle==$c[0].webhook_ca and
 .namespaceSelector==$g[0].selector and .namespaceSelector.matchLabels=={"kubernetes.io/metadata.name":"trg31-protected"} and
 .matchConditions==null and (.objectSelector==null or .objectSelector=={}))' >/dev/null
}
scope
source=$(jq -er .name source.json)
check_source(){
 sys get pod "$source" -o json|jq -e --slurpfile s source.json --slurpfile c "$cfg" '
 .metadata.uid==$s[0].uid and .metadata.deletionTimestamp==null and .spec.nodeName==$c[0].nodes[0] and
 .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].images.source|split("@")|last)' >/dev/null
}
check_source
sys get pod "$run-agent" -o json|jq -e --slurpfile a agent-created.jsonl --slurpfile c "$cfg" '
 .metadata.uid==$a[0].uid and .metadata.deletionTimestamp==null and .spec.nodeName==$c[0].nodes[0] and
 .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].images.agent|split("@")|last)' >/dev/null
role_ns(){
 case $1 in observer) echo trg31-system;;target) echo trg31-protected;;client|witness) echo trg31-controls;;*) return 3;;esac
}
stage=peers
for role in client target witness observer;do
 ns=$(role_ns "$role")
 kubectl -n "$ns" rollout status "deployment/$role" --timeout=30s >&2
 k -n "$ns" get pods -l "app.kubernetes.io/name=$role" -o json |jq -ce --arg n "$node" --arg role "$role" --slurpfile t target.json '
 select((.items|length)==1)|.items[0]|select(.spec.nodeName==$n and .metadata.deletionTimestamp==null and
 .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0 and
 ($role!="target" or (.metadata.uid==$t[0].uid and .status.containerStatuses[0].containerID==$t[0].cid)))|
 del(.metadata.managedFields)' > "$work/$role.json"
done
obs=$(jq -er .metadata.name "$work/observer.json")
stage=prepare
gen=$(pro get cm trg31-decision -o json|jq -er --slurpfile i "$inv" '
 select(.data.state=="TRUSTED" and .data.operational=="applied" and .data.assessmentUID==$i[0].assessment_uid and
 .data.workloadUID==$i[0].workload_uid)|.data.generation|tonumber')
[[ $gen =~ ^[1-9][0-9]*$ ]]
# Execute the same code as 3.1 plan.py with in-memory Pod documents. The observer
# already runs the pinned evidence.py and can read, but cannot change, decisions.
jq -nc --slurpfile cl "$work/client.json" --slurpfile t "$work/target.json" --slurpfile w "$work/witness.json" \
 --slurpfile o "$work/observer.json" --slurpfile c "$cfg" --slurpfile i "$inv" --rawfile code plan.py --argjson g "$gen" '
 {code:$code,boot:$i[0].boots[0],pods:{client:$cl[0],target:$t[0],witness:$w[0],observer:$o[0]},
 spec:{run:$c[0].run,backend:"C",assessment_uid:$i[0].assessment_uid,workload_uid:$i[0].workload_uid,image:$c[0].images.probe,
 generation:($g+1),duration_s:80}}'|
 sys exec -i "$obs" -c observer -- python3 -I -B -S -c '
import sys,time,json,hashlib
v=json.load(sys.stdin)
assert v["boot"]==open("/proc/sys/kernel/random/boot_id").read().strip()
raw=v["code"].replace("\r\n","\n").encode()
assert hashlib.sha256(raw).hexdigest()=="52d894ba5c19430f734f7e3556edcfaae2d2400392b6eb0e5e9b61bb67b0dd21"
env={"__name__":"trg31_plan","__file__":"/opt/trg31/plan.py"}
exec(compile(raw,"plan.py","exec"),env)
now=time.time_ns()
v["spec"]["start_ns"]=(now//10**9+100)*10**9
p,m=env["generate"](v["spec"],v["pods"],now)
print(json.dumps(p,sort_keys=True,separators=(",",":")))' > "$work/plan.json"
plan=$(<"$work/plan.json")
hash=$(printf '%s' "$plan"|sha256sum)
hash=${hash%% *}
[[ $hash =~ ^[0-9a-f]{64}$ ]]
stage=distribute
for ns in trg31-system trg31-controls trg31-protected;do
 patch=$(k -n "$ns" get cm trg31-probes -o json|jq -ce --arg run "$run" --arg plan "$plan" '
 select(.metadata.labels["trg32.io/pilot"]==$run and .data=={"plan.json":"{}"} and .metadata.deletionTimestamp==null)|
 [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
 {op:"test",path:"/data/plan.json",value:"{}"},{op:"replace",path:"/data/plan.json",value:$plan}]')
 k -n "$ns" patch cm trg31-probes --type=json -p "$patch" -o json|jq -ce --arg plan "$plan" '
 select(.data["plan.json"]==$plan)|{uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$work/$ns.json"
done
stage=projection
for role in client target witness observer;do
 ns=$(role_ns "$role")
 name=$(jq -er .metadata.name "$work/$role.json")
 c=app
 if [[ $role == observer ]];then c=observer;fi
 for _ in {1..100};do
  lines=$(k -n "$ns" logs "$name" -c "$c" --limit-bytes=2200)
  if [[ -n $lines ]];then break;fi
  sleep 1
 done
 [[ -n $lines ]]
 printf '%s\n' "${lines%%$'\n'*}" |jq -ce --arg r "$role" --arg h "$hash" --slurpfile i "$inv" '
  select(.kind=="open" and .seq==0 and .role==$r and .plan==$h and .data.boot==$i[0].boots[0])' > "$work/$role.open.json"
done
stage=baseline
sleep_until(){
 kubectl --request-timeout=110s -n trg31-system exec "$obs" -c observer -- python3 -I -B -S -c '
import time,json,sys
target=json.load(open("/plan/plan.json"))["start_ns"]+int(sys.argv[1])*10**9
now=time.time_ns()
if now-target>1000000000:raise ValueError("missed stimulus")
if target>now:time.sleep((target-now)*1e-9)' "$1"
}
sleep_until 4
for role in client target witness;do
 ns=$(role_ns "$role")
 name=$(jq -er .metadata.name "$work/$role.json")
 k -n "$ns" logs "$name" -c app|jq -se --arg role "$role" --arg h "$hash" '
 [ .[]|select(.kind=="result" and .data.message.seq<5) ] as $r |
 ($r|length)==(if $role=="client" then 20 else 10 end) and all($r[];.data.outcome=="ok" and .plan==$h) and
 ($r|group_by([.data.message.dst,.data.message.mode])|all(.[];map(.data.message.seq)|sort==[0,1,2,3,4]))' >/dev/null
done
stage=withdrawal
check_source
sleep_until 10
sys exec "$source" -c source -- /admission32 issue revoked >&2
stage=issued
