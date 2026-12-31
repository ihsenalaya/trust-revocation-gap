"""Opt-in handoff for a NEW scoped HTTP contrast only. No nominal arm edits."""
from pathlib import Path
import json,hashlib
HERE=Path(__file__).resolve().parent

def once(s,a,b):
    if s.count(a)!=1: raise ValueError("unknown runner")
    return s.replace(a,b)

def runner(script, combined=False):
    if not ("stage=withdrawal" in script and "contrast.study" in script
            and "bridge withdraw" not in script and "bridge restore" not in script):
        raise ValueError("scope")
    need_applied='$d.data.operational=="applied"'
    if combined!=(need_applied in script):raise ValueError("operator")
    # Keep the original jq predicates verbatim, and all original crypto checks
    # at consumption. Delegate only the four fresh API reads to the reader.
    a=script.index("   doc=$(jq -nc --argjson a ",script.index("await_state(){"))
    b=script.index("   if [[ -n $doc ]]",a)
    jq=script[a:b]
    body=r'''handoff32(){
 local state=$1 op=applied doc a b anchor channel raw
 local -a rows
 @REV@
 raw=$(sys exec -i "$run-reader" -c reader -- python3 -I -B - "$journal" "$state" "$op" <<'PY'
@HANDOFF@
PY
 ) || return 4
 mapfile -t rows <<<"$raw"
 [[ @COUNT@ == 4 ]] || return 4
 a=@A@
 anchor=@ROOT@
 channel=@CHANNEL@
 b=@B@
 jq -e --arg s "$state" --arg u "$journal" '
    .metadata.uid==$u and .metadata.deletionTimestamp==null and .data.record!=null and
    (.data.record|fromjson|.State==$s)' <<<"$a" >/dev/null || return 4
@CHECK@
 [[ -n $doc ]] || return 4
 printf '%s\n' "$doc"
}
'''
    for key,value in {"@REV@":"" if combined else 'if [[ $state == REVOKED ]];then op=pending;fi',
              "@HANDOFF@":(HERE/"handoff.py").read_text().strip(),"@CHECK@":jq.rstrip(),
              "@COUNT@":"$"+"{#rows[@]}","@A@":"$"+"{rows[0]}","@ROOT@":"$"+"{rows[1]}",
              "@CHANNEL@":"$"+"{rows[2]}","@B@":"$"+"{rows[3]}"}.items():
        body=once(body,key,value)
    script=once(script,'else ["trg31-anchor"] end','else ["trg31-anchor","trg31-decision"] end')
    script=once(script,"deliver(){",body+"deliver(){")
    script=once(script,'\ndeliver REVOKED\n','\ndeliver REVOKED direct\n')
    script=once(script,'\ndeliver TRUSTED\nack_grant','\ndeliver TRUSTED direct\nack_grant')
    return once(script,' doc=$(await_state "$state" 10)',''' if [[ ${2:-} == direct ]];then
   doc=$(handoff32 "$state") || return 4
 else
   doc=$(await_state "$state" 10)
 fi''')

def adapt(files,combined=False):
    doc=json.loads(files["case.json"])
    if doc["phase"]!="qualification" or doc["contrast"]["counted"] is not False:
        raise ValueError("outside contrast")
    script=runner(files["run.sh"].decode(),combined).encode()
    doc["contrast"].update(handoff="reader-in-pod-v1",script_sha256=hashlib.sha256(script).hexdigest())
    return dict(files,**{"case.json":(json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode(),
                        "run.sh":script})

