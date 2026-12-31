stage=witness
peer witness '{}'
waitpod "$sys" "$run-witness" witness "$img"
base=$(jq -ce --arg host "$node" --arg s "$start" --arg c "$campaign" --arg ns "$NS_UID" '
 .[]|select(.NODE_NAME==$host)|.+{NS_UID:$ns,CAMPAIGN:$c,START_UTC_NS:$s}' <<<"$nodes")
jq -c --argjson scope "$envJSON" '.+$scope' <<<"$base"|cm "$ns" "$run-scope"
# TARGET_SETUP
if [[ $engine == TRG32 ]];then has guard;fi
last=0
deliver(){
 local state=$1 doc gen line
 doc=$(await_state "$state" 10)
 gen=$(jq -er '.Data.record|fromjson|.Generation' <<<"$doc")
 (( gen>=last ))
 if ((gen==last));then return 0;fi
 printf '%s\n' "$doc" > "$run/generation-$gen.json"
 line=$(jq -c --slurpfile t "$run/target.start.json" 'del(.channel,.channelUID,.AnchorRV)+{TargetUID:$t[0].uid,ContainerID:$t[0].container.containerID}' <<<"$doc")
 pro exec -i "$tgt" -c trg31-gate -- /http publish <<<"$line" >&2
 last=$gen
}
grants(){
 local end=$1 now
 while :;do
   now=$(utcus)
   (( now<end )) || return 0
   deliver TRUSTED
   sleep 1
 done
}
spawn(){
 "$@" &
 pid=$!
 printf '%s\n' "$pid" >> "$run/watchers"
}
bridge(){
 local op=$1 state=$2 doc dig evidence linked file
 doc=$(await_state "$state" 10)
 printf '%s\n' "$doc" > "$run/action-$op.json"
 dig=$(jq -er '.Data.record|fromjson|.Digest' <<<"$doc")
 evidence=$(sys logs "$run-proof" -c proof|jq -sec --arg d "$dig" '[.[]|select(.digest==$d)]|select(length==1)|.[0]')
 linked=false
 if [[ $engine == TRG32 ]];then
  pro logs "$tgt" -c app|jq -se 'any(.[];.event=="guard" and .group>1 and .default_deny)' >/dev/null
  linked=true
 else
  pro logs "$tgt" -c app|jq -se 'any(.[];.event=="ready" and .guard==false) and all(.[];.event!="guard")' >/dev/null
 fi
 pro get networkpolicies -o json | np_same "$ns"
 sys get networkpolicies -o json | np_same "$sys"
 file="$run/task-$op.json"
 jq -nc --arg run "$run" --arg node "$node" --arg op "$op" --arg p "$tgt" --arg rs "$rs" --argjson s "$envJSON" \
   --argjson now "$(date +%s)" --argjson linked "$linked" --argjson evidence "$evidence" --slurpfile t "$run/target.start.json" '
   {op:$op,run:$run,node:$node,
    config:{ClusterUID:$s.TRG32_CLUSTER_UID,NamespaceUID:$s.TRG32_NAMESPACE_UID,Namespace:$s.TRG31_NAMESPACE,
    Workload:$s.TRG31_WORKLOAD,Image:$s.TRG31_IMAGE,Backend:$s.TRG31_BACKEND,JournalNamespace:$s.TRG32_JOURNAL_NAMESPACE,
    JournalName:$run,JournalUID:$s.TRG32_JOURNAL_UID,PublicKeyB64:$s.TRG32_PUBLIC_KEY_B64,SourceKeyB64:$s.TRG32_SOURCE_KEY_B64},
    task:{cluster_uid:$s.TRG32_CLUSTER_UID,namespace_uid:$s.TRG32_NAMESPACE_UID,uid:$t[0].uid,
    assessment:$s.TRG31_ASSESSMENT,pod:$p,replicaset:$rs,payload_b64:$evidence.payload_b64,source_signature:$evidence.source_signature,
    exclusive_until_ns:(($now+90)*1000000000)},trg_linked:$linked,lost:0,other_deny_uids:[],witness_deny_uids:[]}' > "$file"
 bash invoke.sh "$file" "$BRIDGE_UID" "$NV_UID" "$KUBE_SYSTEM_UID" "$run/bridge-$op" >&2
}
stage=trusted
if [[ $engine == TRG32 ]];then
 deliver TRUSTED
 spawn grants "$((begin+2800000))"
fi
has ready
stage=client
peer client "$(jq -nc --slurpfile t "$run/target.start.json" --slurpfile w "$run/witness.start.json" '
 {TARGET_IP:$t[0].ip,TARGET_UID:$t[0].uid,WITNESS_IP:$w[0].ip,WITNESS_UID:$w[0].uid}')"
waitpod "$sys" "$run-client" client "$img"
stage=exclusive
inventory initial
bridge probe TRUSTED
watch_nv(){
 kubectl --request-timeout=300s -n trg32-nv exec -i nv32-bridge -c bridge -- python3 -I -B -u - "$run" "$start" > "$run/nv-watch.jsonl" <<'PY'
# NVWATCH
PY
}
spawn watch_nv
stage=sensors
sensor
costs
for sensor in reader cost0 cost1;do
 sys logs "$run-$sensor" -c "$sensor"|jq -se '.[0]|.pre==true or .event=="pre"' >/dev/null
done
[[ $(utcus) -lt $((begin-12000000)) ]]
untilus "$((begin-11000000))"
inventory before
stage=admission
# Preserve every raw bracket. Compare integer nanoseconds in an existing read-only observer.
untilus "$((begin-400000))"
for t in timer0 timer1;do
 sys logs "$run-$t" -c "$t" > "$run/$t.pre.jsonl"
done
cat "$run/timer0.pre.jsonl" "$run/timer1.pre.jsonl" |
 sys exec -i "$run-proof" -c proof -- python3 -I -B -c '
import sys,json
groups={}
for line in sys.stdin:
    row=json.loads(line)
    if row["event"]=="clock":
        groups.setdefault(row["uid"],[]).append((row["seq"],row["sample"]))
if len(groups)!=2: raise SystemExit(3)
for rows in groups.values():
    rows=rows[:481]
    if [r[0] for r in rows]!=list(range(481)):raise SystemExit(4)
    t=[r[1] for r in rows]
    if not all(x["lo"]<=x["hi"] for x in t):raise SystemExit(5)
    times=[(x["lo"]+x["hi"])//2 for x in t]
    if not all(200000000<=b-a<=300000000 for a,b in zip(times,times[1:])) or times[-1]-times[0]<119950000000:raise SystemExit(6)
    amp=max(x["utc"]-x["lo"] for x in t)-min(x["utc"]-x["hi"] for x in t)
    if amp>5000000:raise SystemExit(7)
    print(json.dumps({"samples":len(t),"amplitude_ns":amp}))' > "$run/clock.jsonl"
[[ $(utcus) -lt $((begin+4300000)) ]]
trigger(){
 local event=$1 point=$2 sent
 untilus "$point"
 sent=$(utcus)
 printf '%s000\n' "$sent" > "$run/$event.json"
 ((sent>=point && sent-point<=50000))
 if [[ $stimulus == quarantine ]];then issue "$event";fi
}
stage=withdrawal
trigger revoked "$((begin+5000000))"
if [[ $stimulus == quarantine ]];then
 if [[ $engine == TRG32 ]];then
  deliver REVOKED
  has REVOKED
 else
  bridge withdraw REVOKED
 fi
elif [[ $engine == TRG32 ]];then
 spawn grants "$((begin+62500000))"
fi
stage=restoration
trigger trusted "$((begin+65000000))"
if [[ $engine == TRG32 ]];then
 if [[ $stimulus == quarantine ]];then deliver TRUSTED;fi
 grants "$((begin+80800000))"
elif [[ $stimulus == quarantine ]];then
 bridge restore TRUSTED
fi
stage=capture
untilus "$((begin+87300000))"
has sealed
inventory after
[[ $(wc -l < "$run/nv-watch.jsonl") == 161 ]]
scope
stage=collected
