watch_start(){
 local role=$1 path=$2 filter=$3 now duration rv
 now=$(utcus)
 duration=$(( (begin-now)/1000000+87 ))
 ((duration>88 && duration<300))
 local query="$path?limit=256"
 if [[ -n $filter ]];then query="$query&fieldSelector=metadata.name%3D$filter";fi
 if [[ $role == *-hc ]];then
   query="$query&labelSelector=trg.campaign%2Fid%3Dtrg31-hc"
   k get --raw "$query" |jq -ce '
      select((.metadata.continue//"")=="" and (.items|type)=="array") |
      {metadata:{resourceVersion:.metadata.resourceVersion},
       items:[.items[].metadata|{uid,name,link:.labels["trg32.io/link"]}]}' >"$run/$role.snapshot.json"
   jq -e --arg r "$run" 'all(.items[]; .link!=$r and (.name|startswith("target-") or startswith($r+"-")|not))' "$run/$role.snapshot.json" >/dev/null
 else
   k get --raw "$query" >"$run/$role.snapshot.json"
   if [[ $role == *-np ]];then
      np_same "${role%-np}" < "$run/$role.snapshot.json"
   else jq -e '.items==[]' "$run/$role.snapshot.json" >/dev/null;fi
 fi
 rv=$(jq -er 'select((.metadata.continue//"")=="")|.metadata.resourceVersion|select(test("^[a-zA-Z0-9._-]+$"))' "$run/$role.snapshot.json")
 watch_request "$role" "$query" "$rv" "$duration" &
 printf '%s\n' "$!" >> "$run/watchers"
}
watch_request(){
 local role=$1 query=$2 rv=$3 duration=$4 low
 low=$(utcus)
 local route="$query&watch=true&allowWatchBookmarks=true&timeoutSeconds=$duration&resourceVersion=$rv"
 if [[ $role == *-hc ]];then
  kubectl --request-timeout="$((duration+4))s" get --raw "$route" | jq -c '
    {type,object:(.object.metadata|{name,uid,link:.labels["trg32.io/link"],resourceVersion})}' > "$run/$role.events.jsonl"
 else
  kubectl --request-timeout="$((duration+4))s" get --raw "$route" > "$run/$role.events.jsonl"
 fi
 if [[ $role != anchors ]];then
   jq -se 'all(.[];.type=="BOOKMARK")' "$run/$role.events.jsonl" >/dev/null
 fi
 printf '{"begin":%s000,"end":%s000}\n' "$low" "$(utcus)" > "$run/$role.window.json"
}
watch_filters(){
 : >"$run/watchers"
 watch_start anchors "/api/v1/namespaces/$ns/configmaps" trg31-anchor
 for a in "$ns" "$sys";do
  watch_start "$a-np" "/apis/networking.k8s.io/v1/namespaces/$a/networkpolicies" ""
  watch_start "$a-hc" "/api/v1/namespaces/$a/pods" ""
  if [[ $hasCnp == *ciliumnetworkpolicies.cilium.io* ]];then
    watch_start "$a-cnp" "/apis/cilium.io/v2/namespaces/$a/ciliumnetworkpolicies" ""
  fi
 done
 if [[ $hasCnp == *ciliumclusterwidenetworkpolicies.cilium.io* ]];then
    watch_start ccnp "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies" ""
 fi
 printf '%s\n' "$hasCnp" > "$run/cni.log"
}
