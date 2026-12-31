 if [[ $op == probe ]];then
  local choose_limit version_us age_us
  [[ $state == TRUSTED ]]
  choose_limit=$(( $(utcus)+10000000 ))
  while :;do
   (( $(utcus)<choose_limit && $(utcus)<begin-12000000 )) || return 4
   doc=$(await_state TRUSTED 5)
   # Version is issued_at in Unix ns. Rounding here is used for scheduling
   # only. The original signed string and the measured timestamps are intact.
   version_us=$(jq -er '.Data.record|fromjson|select(.State=="TRUSTED" and .Generation>=2)|.Version/1000|floor' <<<"$doc") || return 4
   age_us=$(( $(utcus)-version_us ))
   jq -c --argjson age "$age_us" '.Data.record|fromjson|{generation:.Generation,digest:.Digest,age_us:$age}' <<<"$doc" >> "$run/probe-choice.jsonl"
   (( age_us>=0 && age_us<=1100000 )) && break
   sleep .1
  done
 else
  doc=$(await_state "$state" 10)
 fi
