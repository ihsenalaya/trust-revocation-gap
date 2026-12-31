"""Separate, non-nominal contribution experiment. No remote calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
LIVE=HERE.parents[1]/"neuvector"/"live"
sys.path.insert(0,str(LIVE))
import arm,series,comparison

HTTP="sha256:6844d32719f91c0446ec83a896aaed86f06a3b8cd61b263103b61641261ac2b8"
STUDY="trg32-http-actuator-ablation-v1"
once=comparison.once
check=arm.check
sha=lambda v:hashlib.sha256(v).hexdigest()

def section(s,begin,end,body):
    check(s.count(begin)==1,"start marker "+begin)
    i=s.index(begin)
    j=s.index(end,i+len(begin))
    return s[:i]+body+s[j:]

def runner(observer):
    check(observer in ("passive","absent"),"observer")
    s=series.runner()
    s=once(s,'[[ $phase == comparison || $phase == qualification ]]',
      '''[[ $phase == qualification && $campaign == contrast-* && $stimulus == quarantine ]]
jq -e --arg study "@STUDY@" --arg observer "@OBSERVER@" '
 .contrast.study==$study and .contrast.observer==$observer and
 .contrast.treatment==(if .position.arm=="TRG32" then "ebpf" else "no-filter" end)
 and .contrast.counted==false' "$cfg" >/dev/null'''.replace("@STUDY@",STUDY).replace("@OBSERVER@",observer))

    # Read the same target and owners in both modes. Keep credentials and
    # arbitrary process contents out of the roster. Both arms include the
    # control process and target application, named "agent" by the common sensor.
    s=once(s,' mkdir -m 700 "$dir"',''' mkdir -m 700 "$dir"
 pro get pod "$tgt" -o json > "$dir/target.json"
 pro get rs "$rs" -o json > "$dir/replicaset.json"
 pro get deployment target -o json > "$dir/deployment.json"
 pro get artifacttrustassessments.trust.trustgap.io assessment -o json > "$dir/assessment.json"''')
    s=section(s,' if [[ $engine == TRG32 ]];then\n    watchpod app',' for i in 0 1;do',
      ''' watchpod app "$tgt" "$ns" "$(jq -er .uid "$run/target.start.json")" agent
''')
    # Keep the same signed withdrawal and explicit restoration. In the
    # no-filter arm record the envelope WITHOUT publishing it to any actuator.
    s=once(s,' pro exec -i "$tgt" -c trg31-gate -- /http publish <<<"$line" >&2',
       ''' if [[ $engine == TRG32 ]];then
   pro exec -i "$tgt" -c trg31-gate -- /http publish <<<"$line" >&2
 fi''')
    s=section(s,'stage=trusted\nif [[ $engine == TRG32 ]];then','has ready',
       '''stage=trusted
deliver TRUSTED
spawn grants "$((begin+2800000))"
''')
    s=section(s,'stage=withdrawal\ntrigger revoked','stage=capture',
       '''stage=withdrawal
trigger revoked "$((begin+5000000))"
deliver REVOKED
if [[ $engine == TRG32 ]];then has REVOKED;fi
stage=restoration
trigger trusted "$((begin+65000000))"
deliver TRUSTED
ack_grant "$run/generation-$last.json"
grants "$((begin+80800000))"
''')
    s=once(s,' local op=$1 state=$2 doc dig evidence linked file',
      ''' local op=$1 state=$2 doc dig evidence linked file
 [[ $op == probe && $state == TRUSTED ]]''')
    if observer=="passive":
        # The only operation reaching the bridge is its read-only probe.
        s=once(s,'for expected in ("probe","withdraw","restore"):','for expected in ("probe",):')
        s=once(s,'if p["arm"]!="NeuVector" or p["stimulus"]!="quarantine":break','require(doc["op"]=="probe","only_reads")')
    else:
        # No privileged pod, credential or local substitute is created for NV.
        s=section(s,'[[ $BRIDGE_UID =~','nodes=$(k get node',
            '''no_nv(){
 local name
 name=$(k get namespace trg32-nv --ignore-not-found=true -o name) || return 4
 [[ -z $name ]] || return 4
}
no_nv
''')
        s=section(s,'\nnv get ds neuvector-enforcer-pod','leaf_ns_uid=','\n')
        s=once(s,' watch_start anchors',' watch_start no-nv /api/v1/namespaces trg32-nv\n watch_start anchors')
        s=section(s,' nv get ds neuvector-enforcer-pod',' for a in "$ns" "$sys";do',' no_nv\n')
        s=section(s,'open_broker(){','bridge(){','')
        s=once(s,' push_rpc "$file" "$run/bridge-$op"',' no_nv')
        s=section(s,'inventory initial\nopen_broker','stage=sensors',
                 'inventory initial\nbridge probe TRUSTED\n')
        s=once(s,'[[ $(wc -l < "$run/nv-watch.jsonl") == 161 ]]','no_nv')
    for bad in ("bridge withdraw","bridge restore","issue renew"):
        check(bad not in s,"actuator")
    return s

def render(run,nodes,registry,campaign,observer):
    check(re.fullmatch("contrast-[a-z0-9][a-z0-9-]{0,30}",campaign),"campaign")
    check(re.fullmatch("nv32h-0[123578]-[12]",run),"physical_id")
    old=getattr(arm,"HOST_TELEMETRY",False)
    try:
        arm.HOST_TELEMETRY=True
        doc=arm.project(run,nodes,registry,HTTP,"qualification",campaign)
    finally:
        arm.HOST_TELEMETRY=old
    check(doc["position"]["stimulus"]=="quarantine","stimulus")
    body=runner(observer).encode()
    mode="ebpf" if doc["position"]["arm"]=="TRG32" else "no-filter"
    doc["policy_scope"]="hc-deny-v1"
    doc["contrast"]=dict(study=STUDY,treatment=mode,observer=observer,
        id=campaign+"-"+run[6:],counted=False,script_sha256=sha(body))
    return {"case.json":(json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode(),
        "run.sh":body,"cleanup.sh":arm.cleanup().encode(),
        "invoke.sh":(LIVE/"invoke.sh").read_text(encoding="utf-8").encode()}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("run","registry","campaign"):p.add_argument("--"+key,required=True)
    p.add_argument("--nodes",nargs=2,required=True)
    p.add_argument("--observer",choices=("passive","absent"),required=True)
    p.add_argument("--out",type=Path,required=True)
    opts=p.parse_args()
    os.umask(0o077)
    files=render(opts.run,opts.nodes,opts.registry,opts.campaign,opts.observer)
    opts.out.mkdir(exist_ok=False)
    for name,payload in files.items():
        with (opts.out/name).open("xb") as f:f.write(payload)
        print(sha(payload),name)
