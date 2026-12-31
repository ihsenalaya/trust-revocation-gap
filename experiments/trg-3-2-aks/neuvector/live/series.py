"""Unique physical storage per new journal UID, preserving all logical HTTP IDs."""
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import arm,comparison

def fresh_probe(s):
    """Keep the seven live reads inside one signed renewal before the baseline."""
    once=comparison.once
    verify=s[s.index("verify(){",s.index("push_rpc(){")):s.index('run=$(jq -er .run "$doc")',s.index("push_rpc(){"))]
    startup=s[s.index(' if [[ -z ${broker_pid:-} ]];then'):s.index('jq -c . "$doc" >&"$infd"')]
    # Start the read-only session before selecting a proof. Do not retry an
    # operation after it reaches the bridge, or replace a restore with renew.
    s=once(s,startup,"")
    s=once(s,"push_rpc(){",'''open_broker(){
 local bridge_uid=$BRIDGE_UID line
'''+verify+startup+'''
 [[ ! -e "$run/session.json" ]]
 IFS= read -r -t 12 -u "$outfd" line
 jq -e --arg r "$run" '.session_stat.run==$r and .session_stat.start_ticks>0' <<<"$line" >/dev/null
 printf '%s\\n' "$line" > "$run/session.json"
}
push_rpc(){''')
    s=once(s,"inventory initial\nbridge probe TRUSTED","inventory initial\nopen_broker\nbridge probe TRUSTED")
    a=s.index(' doc=$(await_state "$state" 10)',s.index("bridge(){"))
    b=s.index(' linked=false',a)
    c=s.index(' file="$run/task-$op.json"',b)
    # Read the pod and both namespace inventories first, then select the
    # signed record. Probing is still outside the 80 s measurement window.
    proof=s[a:b]
    proof=once(proof,' doc=$(await_state "$state" 10)',(HERE/'fresh_probe.sh').read_text(encoding="utf-8").rstrip())
    return s[:a]+s[b:c]+proof+s[c:]

def watched_probe(s):
    once=comparison.once
    s=once(s,"await_state(){",(HERE/"grant_watch.sh").read_text(encoding="utf-8")+"\nawait_state(){")
    s=once(s,'   a=$(sys get cm "$run" -o json)','''   if [[ ${3:-} == probe ]];then
     (( $(utcus)<choose_limit )) || return 4
     a=$(probe_latest)
   else a=$(sys get cm "$run" -o json);fi''')
    s=once(s,'''   anchor=$(pro get cm trg31-anchor -o json --ignore-not-found)
   channel=$(pro get cm trg31-decision -o json --ignore-not-found)''','''   if [[ ${3:-} == probe || ${3:-} == bridge ]];then
     local anchor_pid
     exec 8< <(k get --raw "/api/v1/namespaces/$ns/configmaps/trg31-anchor")
     anchor_pid=$!
     channel=$(k get --raw "/api/v1/namespaces/$ns/configmaps/trg31-decision")
     anchor=$(cat <&8)
     exec 8<&-
     wait "$anchor_pid" || return 4
   else
     anchor=$(pro get cm trg31-anchor -o json --ignore-not-found)
     channel=$(pro get cm trg31-decision -o json --ignore-not-found)
   fi''')
    s=once(s,'   b=$(sys get cm "$run" -o json)','''   if [[ ${3:-} == probe || ${3:-} == bridge ]];then
     b=$(k get --raw "/api/v1/namespaces/$sys/configmaps/$run")
   else b=$(sys get cm "$run" -o json);fi''')
    s=once(s,'  choose_limit=$(( $(utcus)+10000000 ))','  choose_limit=$(( $(utcus)+10000000 ))\n  probe_watch')
    s=once(s,'   doc=$(await_state TRUSTED 5)','   doc=$(await_state TRUSTED 5 probe)')
    s=once(s,'  doc=$(await_state "$state" 10)\n fi','  doc=$(await_state "$state" 10 bridge)\n fi')
    s=once(s,'push_rpc(){',(HERE/"fenced_reads.sh").read_text(encoding="utf-8")+"\npush_rpc(){")
    start=s.index('        kubectl --request-timeout=3s get --raw "$path"')
    end=s.index("    elif jq -e 'has(\"event\")'",start)
    return s[:start]+'        rpc_reply "$n" "$path"\n'+s[end:]

def runner():
    s=comparison.runner()
    once=comparison.once
    s=once(s,'name=$run-archive-$ix','name=$run-${journal:-$campaign}-archive-$ix')
    s=once(s,'        for expected in ("probe","withdraw","restore"):',
          '''        import relay,re
        uid=sys.argv[3]
        require(re.fullmatch(r"[a-f0-9-]{36}",uid),"uid")
        relay.OUT=OUT/uid
        relay.OUT.mkdir(mode=0o700,exist_ok=False)
        for expected in ("probe","withdraw","restore"):''')
    s=once(s,'            p=trial(doc)','            p=trial(doc)\n            require(doc["config"]["JournalUID"]==uid,"foreign_journal")')
    s=once(s,'"$payload" "$run" "$((begin+83000000))000";','"$payload" "$run" "$((begin+83000000))000" "$journal";')
    s=once(s,'- "$run" "$start" > "$run/nv-watch.jsonl"','- "$run" "$start" "$journal" > "$run/nv-watch.jsonl"')
    s=once(s,'run,stamp=sys.argv[1:]','run,stamp,journal_id=sys.argv[1:]\nrequire(re.fullmatch(r"[a-f0-9-]{36}",journal_id),"uid")')
    s=once(s,'data=json.loads((OUT/run/"target").read_bytes())','data=json.loads((OUT/journal_id/run/"target").read_bytes())')
    s=watched_probe(fresh_probe(s))
    once=comparison.once
    s=once(s,'waitpod "$sys" "$run-source" source "$control"', '''source_image=$(jq -er '.source.spec.containers[0].image' "$cfg")
[[ $source_image == */trg/d32-grant@'''+arm.SIGNER+''' ]]
waitpod "$sys" "$run-source" source "$source_image"''')
    opening='await_state TRUSTED 20 > "$run/open.json"'
    s=once(s,opening,'''ack_grant(){
 sys exec -i "$run-source" -c source -- /admission32 ack < "$1" >&2
}
'''+opening+'\nack_grant "$run/open.json"')
    s=once(s,'then deliver TRUSTED;fi','then deliver TRUSTED;ack_grant "$run/generation-$last.json";fi')
    return once(s,' bridge restore TRUSTED\n',' bridge restore TRUSTED\n ack_grant "$run/action-restore.json"\n')

if __name__=="__main__":
    if "--phase" not in sys.argv:raise SystemExit("--phase qualification or comparison required")
    s=runner()
    arm.runner=lambda:s
    arm.HOST_TELEMETRY=True
    arm.main()
