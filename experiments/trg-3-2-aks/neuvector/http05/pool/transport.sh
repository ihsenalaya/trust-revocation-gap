# Run-command process only. No listener on TCP, secondary credential or response cache.
pool_pid=
pool_dir=
pool_version=VERSION_HERE
pool_call(){
 curl --disable --silent --show-error --noproxy '*' --proto '=http' --unix-socket "$pool_sock" --max-time 3 --retry 0 "$@"
}
pool_alive(){
 local arg
 [[ -n $pool_pid && -S $pool_sock && -r /proc/$pool_pid/cmdline ]] || return 4
 while IFS= read -r -d '' arg;do
   if [[ $arg == "--unix-socket=$pool_sock" ]];then return 0;fi
 done < "/proc/$pool_pid/cmdline"
 return 4
}
pool_start(){
 local start i mask route deny1 deny2
 start=$(utcus)
 [[ $run =~ ^nv32h-0[1-8]-[12]-h5$ && $ns == trg31-hc-a && $sys == trg31-hc-u ]]
 [[ $rs =~ ^target-[a-z0-9]{6,12}$ && $tgt =~ ^$rs-[a-z0-9]{5}$ ]]
 mask=$(umask)
 umask 077
 pool_dir=$(mktemp -d)
 umask "$mask"
 pool_sock=$pool_dir/k
 route="/api/v1/namespaces/$sys/configmaps/$run"
 route+="|/apis/trust[.]trustgap[.]io/v1alpha1/namespaces/$ns/artifacttrustassessments/assessment"
 route+="|/apis/apps/v1/namespaces/$ns/deployments/target|/apis/apps/v1/namespaces/$ns/replicasets/$rs"
 route+="|/api/v1/namespaces/$ns/pods/$tgt|/api/v1/namespaces/$ns/configmaps/trg31-anchor|/api/v1/namespaces/$ns/configmaps/trg31-decision"
 kubectl proxy --unix-socket="$pool_sock" --disable-filter=false --accept-hosts='^localhost$' \
   --accept-paths="^($route)$" --reject-methods='^([^G].*|G|G[^E].*|GE|GE[^T].*|GET.+)$' </dev/null >/dev/null 2>&1 &
 pool_pid=$!
 for ((i=0;i<80;i++)); do
   if pool_alive;then break;fi
   kill -0 "$pool_pid" || return 4
   sleep 0.05
 done
 pool_alive
 deny1=$(pool_call -o /dev/null -w '%{http_code}' http://localhost/)
 deny2=$(pool_call -I -o /dev/null -w '%{http_code}' "http://localhost/api/v1/namespaces/$sys/configmaps/$run")
 [[ "$deny1" == 403 && "$deny2" == 403 ]]
 printf '{"run":"%s","sha256":"%s","script_sha256":"%s","start_us":%s,"ready_us":%s,"wrong_path":%s,"wrong_method":%s}\n' \
  "$run" "$pool_version" "${pool_sha:-missing}" "$start" "$(utcus)" "$deny1" "$deny2" > "$run/pool.json"
}
pool_read(){
 local code payload
 pool_alive || return 4
 payload=$(pool_call --write-out $'\n%{http_code}' "http://localhost$1") || return 4
 code=${payload##*$'\n'}
 [[ $code == 200 ]] || return 4
 printf '%s' "${payload%$'\n'*}"
}
pool_get(){
 local status
 pool_alive || return 4
 status=$(pool_call -o "$2" -w '%{http_code}' "http://localhost$1") || return 4
 [[ $status == 200 ]] || return 4
}
pool_close(){
 local status=0
 [[ -n $pool_pid ]] || return 0
 pool_alive || return 4
 kill -TERM "$pool_pid" || return 4
 wait "$pool_pid" || status=$?
 [[ $status == 143 || $status == 0 ]] || return 4
 if [[ -S $pool_sock ]]; then rm -- "$pool_sock" || return 4;fi
 rmdir -- "$pool_dir" || return 4
 printf '{"run":"%s","closed_us":%s,"exit":%s}\n' "$run" "$(utcus)" "$status" > "$run/pool-close.json"
 pool_pid=
}
