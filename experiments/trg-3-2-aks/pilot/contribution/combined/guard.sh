# Additional checks inside the existing command host only. No policy mutation
# here. A signed controller record and exact Kubernetes objects are mandatory.
selected_now(){
 local name=$1
 # Use the API List directly. Some kubectl printers rebuild generic Lists with
 # empty metadata. Only the server List resourceVersion anchors the watch.
 k get --raw "$selected_query" | jq -ce --arg uid "$target_uid" --arg r "$run" --arg n "$ns" --arg t "$tgt" '
   select(.apiVersion=="v1" and .kind=="PodList" and (.metadata.continue//"")=="" and
          (.metadata.resourceVersion|test("^[a-zA-Z0-9._-]+$")) and (.items|length)==1) |
   .items[0].metadata as $m |
   select($m.deletionTimestamp==null and $m.namespace==$n and $m.name==$t and
          $m.uid==$uid and $m.labels["trg32.io/link"]==$r and
          $m.labels["trg31.io/target"]=="target" and $m.labels["trg32.io/role"]=="target") |
   {uid:$m.uid,name:$m.name,namespace:$m.namespace,link:$m.labels["trg32.io/link"],
    rv:.metadata.resourceVersion,pod_rv:$m.resourceVersion}' >"$run/selected-$name.json"
}
watch_target(){
 local rv duration
 target_uid=$(jq -er .uid "$run/target.start.json")
 selected_query="/api/v1/namespaces/$ns/pods?labelSelector=trg31.io%2Ftarget%3Dtarget"
 selected_now initial
 rv=$(jq -er '.rv|select(test("^[a-zA-Z0-9._-]+$"))' "$run/selected-initial.json")
 duration=$(( (begin-$(utcus))/1000000+87 ))
 ((duration>88 && duration<300))
 (
  local low
  low=$(utcus)
  kubectl --request-timeout="$((duration+4))s" get --raw "$selected_query&watch=true&allowWatchBookmarks=true&timeoutSeconds=$duration&resourceVersion=$rv" |
    jq -c 'if .type=="BOOKMARK" then {type} else
      {type,uid:.object.metadata.uid,rv:.object.metadata.resourceVersion,name:.object.metadata.name,
       namespace:.object.metadata.namespace,
       link:.object.metadata.labels["trg32.io/link"],target:.object.metadata.labels["trg31.io/target"],
       terminating:(.object.metadata.deletionTimestamp!=null)} end' > "$run/selected.events.jsonl" || {
         exit 4
       }
  jq -se --arg u "$target_uid" --arg r "$run" --arg n "$ns" --arg p "$tgt" '
   all(.[];.type=="BOOKMARK" or (.type=="MODIFIED" and .uid==$u and .link==$r and
   .namespace==$n and .name==$p and .target=="target" and .terminating==false and
   (.rv|length)>0))' "$run/selected.events.jsonl" >/dev/null
  printf '{"begin":%s000,"end":%s000}\n' "$low" "$(utcus)" >"$run/selected.window.json"
 ) &
 printf '%s\n' "$!" >>"$run/watchers"
}
policy_active(){
 local uid a b
 selected_now active
 a=$(utcus)
 pro get networkpolicy "$policy" -o json |jq -ce --arg u "$assessment" --arg w "$workload" '
   select(.metadata.name=="trustgap-quarantine-target" and .metadata.deletionTimestamp==null and
          .metadata.labels["trg31.io/assessment"]==$u and .metadata.labels["trg31.io/workload"]==$w and
          (.metadata.ownerReferences|length)==1 and .metadata.ownerReferences[0].uid==$u and
          .metadata.ownerReferences[0].controller==true and
          .spec.podSelector=={matchLabels:{"trg31.io/target":"target"}} and
          (.spec.policyTypes|sort)==["Egress","Ingress"] and
          (.spec.ingress//[])==[] and (.spec.egress//[])==[])' >"$run/active.np.json"
 b=$(utcus)
 uid=$(jq -er '.metadata.uid|select(length==36)' "$run/active.np.json")
 pro get cm trg31-anchor -o json |jq -ce --arg u "$uid" --slurpfile rec "$run/generation-$last.json" '
   select(.metadata.uid==$rec[0].AnchorUID and .metadata.annotations["trg31.io/np-uid"]==$u and
          .data.record==$rec[0].Data.record)' >"$run/active.anchor.json"
 printf '{"begin":%s000,"end":%s000}\n' "$a" "$b" > "$run/active.window.json"
}
policy_released(){
 local a name
 a=$(utcus)
 name=$(pro get networkpolicy "$policy" --ignore-not-found -o name) || return 4
 [[ -z "$name" ]] || return 4
 printf '{"begin":%s000,"end":%s000,"absent":true}\n' "$a" "$(utcus)" > "$run/released.window.json"
 selected_now released
}
