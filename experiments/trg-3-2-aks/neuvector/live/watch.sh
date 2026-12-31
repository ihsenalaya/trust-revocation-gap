watch_start(){
 local role=$1 path=$2 filter=$3 now duration rv
 now=$(utcus)
 duration=$(( (begin-now)/1000000+87 ))
 ((duration>88 && duration<300))
 local query="$path?limit=256"
 if [[ -n $filter ]];then query="$query&fieldSelector=metadata.name%3D$filter";fi
 k get --raw "$query" >"$run/$role.snapshot.json"
 rv=$(jq -er 'select((.metadata.continue//"")=="" and .items==[])|.metadata.resourceVersion|select(test("^[a-zA-Z0-9._-]+$"))' "$run/$role.snapshot.json")
 watch_request "$role" "$query" "$rv" "$duration" &
 printf '%s\n' "$!" >> "$run/watchers"
}
watch_request(){
 local role=$1 query=$2 rv=$3 duration=$4 low
 low=$(utcus)
 kubectl --request-timeout="$((duration+4))s" get --raw "$query&watch=true&allowWatchBookmarks=true&timeoutSeconds=$duration&resourceVersion=$rv" \
    > "$run/$role.events.jsonl"
 printf '{"begin":%s000,"end":%s000}\n' "$low" "$(utcus)" > "$run/$role.window.json"
}
watch_filters(){
 : >"$run/watchers"
 watch_start anchors "/api/v1/namespaces/$ns/configmaps" trg31-anchor
 for a in "$ns" "$sys";do
  watch_start "$a-np" "/apis/networking.k8s.io/v1/namespaces/$a/networkpolicies" ""
  if [[ $hasCnp == *ciliumnetworkpolicies.cilium.io* ]];then
    watch_start "$a-cnp" "/apis/cilium.io/v2/namespaces/$a/ciliumnetworkpolicies" ""
  fi
 done
 if [[ $hasCnp == *ciliumclusterwidenetworkpolicies.cilium.io* ]];then
    watch_start ccnp "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies" ""
 fi
 printf '%s\n' "$hasCnp" > "$run/cni.log"
}
