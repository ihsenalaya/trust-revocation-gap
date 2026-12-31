"""Emit an all-window observer edition. The qualification renderer is independent."""
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import arm

def once(s,old,new):
    if s.count(old)!=1:raise ValueError("renderer changed: "+old[:24])
    return s.replace(old,new)

def runner():
    base=arm.runner()
    invoke=arm.pin(HERE/"invoke.sh","67c91f4567d9e4695f63c92af8eea86afc23a08a26e3e9ed5f251a3c72680126")
    broker=invoke[invoke.index("verify(){"):invoke.index("wait \"$pid\"")]
    before=broker[:broker.index("coproc CHANNEL")]
    after=broker[broker.index("jq -c . \"$doc\""):]
    after=once(after,'    if jq -e \'has("get")\'', """    if jq -e 'has("session_stat")' >/dev/null <<<"$line"; then
        [[ ! -e "$run/session.json" ]]
        printf '%s\\n' "$line" > "$run/session.json"
    elif jq -e 'has("get")'""")
    session="""push_rpc(){
 local doc=$1 dest=$2 bridge_uid=$BRIDGE_UID pod rs ok n path now line
"""+before+"""
 if [[ -z ${broker_pid:-} ]];then
    payload=$(cat <<'PY'
"""+(HERE/"actuator.py").read_text(encoding="utf-8")+"""
PY
)
    coproc CHANNEL { kubectl --request-timeout=300s -n trg32-nv exec -i nv32-bridge -c bridge -- python3 -I -B -u -c "$payload" "$run" "$((begin+83000000))000"; }
    outfd=${CHANNEL[0]}
    infd=${CHANNEL[1]}
    broker_pid=$CHANNEL_PID
    printf '%s\\n' "$broker_pid" >> "$run/watchers"
 fi
"""+after+"""
 verify
 [[ $ok == true ]]
}
"""
    base=once(base,"bridge(){",session+"\nbridge(){")
    base=once(base,' bash invoke.sh "$file" "$BRIDGE_UID" "$NV_UID" "$KUBE_SYSTEM_UID" "$run/bridge-$op" >&2',
                  ' push_rpc "$file" "$run/bridge-$op"')
    base=once(base,"prepare_timers(){",(HERE/"watch.sh").read_text(encoding="utf-8")+"\nprepare_timers(){")
    base=once(base,' waitpod "$sys" "$run-proof" proof "$pimg"',' waitpod "$sys" "$run-proof" proof "$pimg"\n watch_filters')
    evidence=next(s for s in base.splitlines() if s.startswith(' evidence=$(sys logs'))
    base=once(base,evidence,''' local release=$(utcus)
 while ! @ORIGINAL@;do
   (( $(utcus)-release < 1500000 )) || return 4
   sleep .05
 done'''.replace('@ORIGINAL@',evidence.lstrip()).replace('local release=$(utcus)','local release;release=$(utcus)'))
    ready=next(s for s in base.splitlines() if s.startswith(' sys logs "$run-$sensor"'))
    base=once(base,ready,''' while ! @ORIGINAL@;do
   (( $(utcus) < begin-12000000 )) || return 4
   sys get pod "$run-$sensor" -o json |jq -e --arg uid "$(jq -er .uid "$run/$sensor.start.json")" '
    .metadata.uid==$uid and .status.phase=="Running" and .metadata.deletionTimestamp==null and .status.containerStatuses[0].restartCount==0' >/dev/null
   sleep .15
 done'''.replace('@ORIGINAL@',ready.lstrip()))
    base=once(base,' sys logs "$run-$t" -c "$t" > "$run/$t.pre.jsonl"', ''' while :;do
   sys logs "$run-$t" -c "$t" > "$run/$t.pre.jsonl"
   if jq -se '[.[]|select(.event=="clock")]|length>=481' "$run/$t.pre.jsonl" >/dev/null;then break;fi
   (( $(utcus) < begin+500000 )) || exit 4
   sleep .05
 done''')

    base=once(base,'if [[ -s $run/watchers ]];then while read -r pid;do wait "$pid" || rc=3;done < "$run/watchers";fi',
       '''if [[ -s $run/watchers && $rc == 0 ]];then while read -r pid;do wait "$pid" || rc=3;done < "$run/watchers";fi''')
    return base

if __name__=="__main__":
    if "--phase" not in sys.argv:raise SystemExit("--phase qualification or comparison required")
    s=runner()
    arm.runner=lambda:s
    arm.HOST_TELEMETRY=True
    arm.main()
