utcus(){ local e=$EPOCHREALTIME;printf '%s' "${e//[.,]/}"; }
untilus(){
 local target=$1 now
 while :;do
   now=$(utcus)
   ((now<target)) || return 0
   if ((target-now>400000));then sleep .15;else sleep .004;fi
 done
}
peer(){
 local role=$1 extra=$2 which settings
 which=$(host "$role")
 settings=$(jq -ce --arg host "$which" --arg ns "$JOURNAL_NS_UID" --arg run "$run" --arg start "$start" --arg camp "$campaign" --argjson extra "$extra" '
  .[]|select(.NODE_NAME==$host)|.+{NS_UID:$ns,CAMPAIGN:$camp,RUN:$run,START_UTC_NS:$start}+$extra' <<<"$nodes")
 jq -c --arg role "$role" --argjson vals "$settings" '
 .[$role]|.spec.containers[0].env+=($vals|to_entries|map(select(.key!="RUN" or $role=="reader")|{name:.key,value:.value}))' "$cfg"|created "$sys"
}
prepare_timers(){
 stage=clocks
 epoch=$(($(date +%s)+162))
 start=${epoch}000000000
 begin=${epoch}000000
 printf '%s\n' "$start" > "$run/start.json"
 printf '%s\n' "$nodes" > "$run/nodes.json"
 peer timer1 '{"REF":"0"}'
 waitpod "$sys" "$run-timer1" timer1 "$img"
 peer timer0 "$(jq -ce '{REF:"1",REMOTE_IP:.ip}' "$run/timer1.start.json")"
 waitpod "$sys" "$run-timer0" timer0 "$img"
 (( $(utcus) < begin-121000000 ))
 stage=proof
 peer proof "$(jq -nc --arg ip "$ip" --arg pk "$source_key" --arg img "$img" '{SOURCE_IP:$ip,SOURCE_KEY:$pk,IMAGE:$img}')"
 waitpod "$sys" "$run-proof" proof "$pimg"
}
watchpod(){
 local role="$1" name="$2" space="$3" id="$4" unit="$5"
 k -n "$space" get pod "$name" -o json |jq -ce --arg id "$id" --arg r "$role" --arg u "$unit" '
 select(.metadata.uid==$id and .metadata.deletionTimestamp==null and .status.phase=="Running")|
 (.status.containerStatuses[]|select(.name==$r and .ready==true and .restartCount==0 and .state.running!=null)) as $c|
 {node:.spec.nodeName,uid:.metadata.uid,unit:$u,cid:$c.containerID,qos:.status.qosClass,img:$c.imageID}' >> "$run/roster.jsonl"
}
sensor(){
 local sensor="$run-reader" n role cfgv
 jq -nc --arg n "$sensor" --arg ns "$sys" --arg r "$run" '{apiVersion:"v1",kind:"ServiceAccount",automountServiceAccountToken:false,
 metadata:{name:$n,namespace:$ns,labels:{"trg32.io/link":$r}}}' |created "$sys"
 for n in "$ns" "$sys";do
  cfgv=$(jq -nc --arg n "$sensor" --arg ns "$n" --arg s "$sys" --arg run "$run" --arg t "$tgt" '
  {apiVersion:"rbac.authorization.k8s.io/v1",metadata:{name:$n,namespace:$ns,labels:{"trg32.io/link":$run}}} as $b|
  [$b+{kind:"Role",rules:[
   {apiGroups:[""],resources:["pods"],verbs:["get"],resourceNames:(if $s==$ns then [$run+"-client",$run+"-witness"] else [$t] end)},
   {apiGroups:[""],resources:["configmaps"],verbs:["get"],resourceNames:(if $s==$ns then [$run] else ["trg31-anchor"] end)}]},
   $b+{kind:"RoleBinding",subjects:[{kind:"ServiceAccount",name:$n,namespace:$s}],roleRef:{apiGroup:"rbac.authorization.k8s.io",kind:"Role",name:$n}}]')
  jq -c '.[]' <<<"$cfgv"|while read -r role;do created "$n" <<<"$role";done
 done
 peer reader "$(jq -nc --arg t "$tgt" '{TARGET:$t}')"
 waitpod "$sys" "$run-reader" reader "$pimg"
}
inventory(){
 local dir="$run/$1" a
 mkdir -m 700 "$dir"
 nv get ds neuvector-enforcer-pod -o json > "$dir/ds.json"
 nv get service neuvector-svc-controller-api -o json > "$dir/svc.json"
 nv get endpointslices.discovery.k8s.io -l kubernetes.io/service-name=neuvector-svc-controller-api -o json > "$dir/slices.json"
 nv get pods -l 'app in (neuvector-enforcer-pod,neuvector-controller-pod)' -o json > "$dir/pods.json"
 jq -e '(.items|length)==3 and all(.items[]; .metadata.deletionTimestamp==null and .status.phase=="Running" and
 .metadata.labels["trg31.io/nv-install"]!=null and all(.status.containerStatuses[];.ready and .restartCount==0))' "$dir/pods.json" >/dev/null
 for a in "$ns" "$sys";do
  k -n "$a" get networkpolicies -o json > "$dir/$a.json"
  np_same "$a" < "$dir/$a.json"
  printf '%s\n' "${np_pin[$a]}" > "$dir/$a.pin.json"
 done
 if [[ $1 == after ]];then
  k api-resources --api-group=cilium.io -o name > "$run/cni-end.log"
  [[ $(<"$run/cni-end.log") == "$hasCnp" ]]
 fi
 printf '%s000\n' "$(utcus)" > "$dir/utc.json"
}
costs(){
 local name uid role unit i clients
 watchpod control "$run-control" "$sys" "$(jq -er .uid "$run/control.start.json")" decision
 if [[ $engine == TRG32 ]];then
    watchpod app "$tgt" "$ns" "$(jq -er .uid "$run/target.start.json")" agent
 else
    watchpod bridge nv32-bridge trg32-nv "$BRIDGE_UID" adapter
    while read -r name uid role;do
      case "$role" in neuvector-controller-pod) unit=controller;;neuvector-enforcer-pod) unit=enforcer;;*) return 3;;esac
      watchpod "$role" "$name" trg32-nv "$uid" "$unit"
    done < <(jq -r '.items[]|.metadata|[.name,.uid,.labels.app]|join(" ")' "$run/initial/pods.json")
 fi
 for i in 0 1;do
  clients=$(jq -sc --arg n "$(host cost$i)" '{ROSTER:(map(select(.node==$n))|tojson)}' "$run/roster.jsonl")
  peer "cost$i" "$clients"
  waitpod "$sys" "$run-cost$i" "cost$i" "$pimg"
 done
}
