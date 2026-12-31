# Preflight only. Do not spend the next grant's margin rechecking an already
# expired candidate. Count complete watch lines; probe_latest validates each
# object against the enrolled CM and ignores an incomplete final line.
next_candidate(){
 local count previous=-1 sample stamp observed age
 while (( $(utcus)<choose_limit && $(utcus)<begin-12000000 ));do
   count=$(wc -l < "$run/probe-grants.jsonl") || return 4
   [[ $count =~ ^[[:space:]]*[0-9]+[[:space:]]*$ ]] || return 4
   (( count>=previous )) || return 4
   if (( count==previous ));then sleep .01;continue;fi
   previous=$count
   sample=$(probe_latest) || return 4
   stamp=$(jq -er --arg uid "$journal" --arg name "$run" --arg n "$sys" '
    select(.metadata.uid==$uid and .metadata.name==$name and .metadata.namespace==$n and .metadata.deletionTimestamp==null)
    |.data.record|fromjson|select(.State=="TRUSTED" and .Generation>=1)|.Version/1000|floor' <<<"$sample") || return 4
   [[ $stamp =~ ^[0-9]+$ ]] || return 4
   observed=$(utcus)
   age=$((observed-stamp))
   printf '{"complete_watch_lines":%d,"observed_us":%s,"issued_us":%s,"age_us":%s}\n' "$count" "$observed" "$stamp" "$age" >> "$run/probe-screen.jsonl" || return 4
   if (( age>=0 && age<=1100000 && observed<choose_limit && observed<begin-12000000 ));then
     printf '%s\n' "$sample";return 0
   fi
 done
 return 4
}
