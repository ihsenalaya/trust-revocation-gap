# One journal GET, five independent GETs in parallel, then a new journal GET.
# Keep the receiver's request order, paths and original two-second age fence.
 rpc_get(){
   local path=$1 slot=$2 low
   low=$(utcus)
   kubectl --request-timeout=3s get --raw "$path" > "$dest/read-$slot.json" || return 4
   printf '{"begin_us":%s,"end_us":%s}\n' "$low" "$(utcus)" > "$dest/time-$slot.json"
 }
 rpc_reply(){
   local slot=$1 path=$2 k index p now
   local -a pids routes
   routes=("/api/v1/namespaces/$sys/configmaps/$run"
    "/apis/trust.trustgap.io/v1alpha1/namespaces/$ns/artifacttrustassessments/assessment"
    "/apis/apps/v1/namespaces/$ns/deployments/target"
    "/apis/apps/v1/namespaces/$ns/replicasets/$rs"
    "/api/v1/namespaces/$ns/pods/$pod"
    "/api/v1/namespaces/$ns/configmaps/trg31-anchor"
    "/api/v1/namespaces/$sys/configmaps/$run")
   index=$(((slot-1)%7))
   [[ $path == "${routes[$index]}" ]] || return 4
   case "$index" in
    0|6) rpc_get "$path" "$slot";;
    1)
     for k in 1 2 3 4 5; do
       rpc_get "${routes[$k]}" "$((slot+k-1))" &
       pids+=("$!")
     done
     local ok=true
     for p in "${pids[@]}"; do wait "$p" || ok=false;done
     [[ $ok == true ]] || return 4;;
   esac
   now=$(jq -er .end_us "$dest/time-$slot.json")
   jq -ce --arg path "$path" --argjson now "$now" '{path:$path,object:.,observed:($now*1000)}' "$dest/read-$slot.json" >&"$infd"
 }
