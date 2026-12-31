# Only for the pre-window probe. Read the journal on a name-scoped watch
# and fence the anchor + channel reads with a second, uncached API GET.
probe_watch(){
 local seed rv
 seed=$(k get --raw "/api/v1/namespaces/$sys/configmaps/$run")
 rv=$(jq -er --arg u "$journal" '
     select(.metadata.uid==$u and .metadata.deletionTimestamp==null) |
     .metadata.resourceVersion|select(test("^[a-zA-Z0-9._-]+$"))' <<<"$seed")
 printf '%s\n' "$seed" > "$run/probe-seed.json"
 : > "$run/probe-grants.jsonl"
 kubectl --request-timeout=16s get --raw "/api/v1/namespaces/$sys/configmaps?fieldSelector=metadata.name%3D$run&resourceVersion=$rv&watch=true&timeoutSeconds=12" \
   > "$run/probe-grants.jsonl" &
 printf '%s\n' "$!" >> "$run/watchers"
}
probe_latest(){
 local line candidate
 candidate=$(<"$run/probe-seed.json")
 # Ignore a write in progress until its terminating newline is present.
 while IFS= read -r line;do
  candidate=$(jq -ce --arg uid "$journal" --arg name "$run" --arg n "$sys" '
    select(.type=="MODIFIED")|.object|
    select(.metadata.uid==$uid and .metadata.name==$name and .metadata.namespace==$n and .metadata.deletionTimestamp==null)' <<<"$line") || return 4
 done < "$run/probe-grants.jsonl"
 printf '%s\n' "$candidate"
}
