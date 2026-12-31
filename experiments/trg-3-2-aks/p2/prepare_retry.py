"""Instrument-only revision. Produce a new runner without altering attempt 01."""
from pathlib import Path
import argparse
from hashlib import sha256

HERE=Path(__file__).resolve().parent
ORIGINAL="6b3e75b8ef99a1c907314374d7b93624cf323d05e68ebc91d1fb1211f48984a9"
PROBE="a9f9b203982982a20500241f8d34e13bf1b935723067f9b9d32d3271d74d9417"

def build():
    raw=(HERE/"run.sh").read_bytes()
    if sha256(raw).hexdigest()!=ORIGINAL or sha256((HERE/"probe.py").read_bytes()).hexdigest()!=PROBE:
        raise ValueError("parent drift")
    src=raw.decode()
    def change(a,b,repeat=1):
        nonlocal src
        if src.count(a)!=repeat:raise ValueError("runner drift at "+repr(a))
        src=src.replace(a,b)
    # A failing command may leave stdout bound to that command's output file
    # until after EXIT. Save the original relay descriptors before redirection.
    change('set -euo pipefail', '''exec 3>&1 4>&2
set -Eeuo pipefail''')
    change('cfg=$1; action=$2',r'''stage=preflight
detail=check
fault(){
 local rc=$1 line=$2 codes=$3
 printf 'P2 error stage=%s detail=%s line=%s code=%s pipeline=%s\n' "$stage" "$detail" "$line" "$rc" "$codes" >&4
 if [[ -n @{opened:-} && -d $opened ]];then
    jq -nc --arg s "$stage" --arg d "$detail" --argjson n "$line" --argjson rc "$rc" --arg p "$codes" \
     '{stage:$s,detail:$d,line:$n,rc:$rc,pipeline:$p}' >> "$opened/faults.jsonl" || :
 fi
}
trap 'fault "$?" "$LINENO" "@{PIPESTATUS[*]}"' ERR
cfg=$1; action=$2'''.replace("@{","$"+"{"))
    change('[[ $run =~ ^trg32-p2-[0-9]{2}$ ', '[[ $run == trg32-p2-02 ')
    change('scope\njq -e --arg ns',r'''scope
[[ $INCIDENT_SHA256 =~ ^[0-9a-f]{64}$ ]]
placement(){
 k get node "$node" -o json|jq -ceS --arg n "$NODE_UID" --arg b "$BOOT_ID" '
  select(.metadata.uid==$n and .status.nodeInfo.bootID==$b)|
  .metadata.labels|{"topology.kubernetes.io/region":.["topology.kubernetes.io/region"],
                    "topology.kubernetes.io/zone":.["topology.kubernetes.io/zone"]}|
  select(all(.[];type=="string" and test("^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")))'
}
topology=$(placement)
jq -e --arg ns''')
    # Admission adds exactly the two node labels. Their presence matters to
    # other policies even if the control policy itself uses only run and role.
    change('--slurpfile cf "$cfg"', '--argjson topology "$topology" --slurpfile cf "$cfg"')
    change('|.metadata.labels] as $labels', '|(.metadata.labels+$topology)] as $labels')
    change('--arg space "$where"', '--arg space "$where" --argjson topology "$topology"')
    change('select(.metadata.labels=={"trg32.io/http-run":$r,"trg32.io/http-role":$role} and',
           'select(.metadata.labels==({"trg32.io/http-run":$r,"trg32.io/http-role":$role}+$topology) and')
    change('--arg a "$space" --slurpfile cfg', '--arg a "$space" --argjson topology "$topology" --slurpfile cfg')
    change('.metadata.labels==$cfg[0].pods[$role].metadata.labels and',
           '.metadata.labels==($cfg[0].pods[$role].metadata.labels+$topology) and')
    change('stage=setup',r'''opened=$run
stage=setup
jq -nc --argjson t "$topology" --arg u "$NODE_UID" --arg b "$BOOT_ID" --arg hash "$INCIDENT_SHA256" '
 {labels:$t,node:$u,boot:$b,retry_of:"trg32-p2-01",incident_sha256:$hash}' > "$run/placement.json"''')
    change('local rc=$? role where ok=false','local rc=$? role where ok=false saved labels')
    change('trap - EXIT\n set +e', 'trap - EXIT ERR\n set +e\n saved=$rc')
    change(' if scope;then\n  ok=true', ''' if scope && labels=$(placement) && [[ $labels == "$topology" ]];then
  ok=true''')
    change('then rc=3;continue;fi', 'then printf "P2 seal identity role=%s stage=%s\\n" "$role" "$stage" >&4; rc=3;continue;fi',2)
    change('> "$run/$role.log" || rc=3','> "$run/$role.log" || { printf "P2 seal logs role=%s\\n" "$role" >&4;rc=3; }')
    change(' else rc=4\n fi',' else rc=4\n fi\n if (( saved!=0 ));then rc=$saved;fi')
    change('> "$run/status.json"', '> "$run/status.json" || exit 5')
    change('done > SHA256SUMS)', 'done > SHA256SUMS) || exit 5')
    change(r'''printf '%s\n' "$bundle";exit "$rc"''',
           r'''if ((rc!=0));then printf 'P2 evidence stage=%s detail=%s code=%s\n' "$stage" "$detail" "$rc" >&4;fi
 printf '%s\n' "$bundle" >&3 || exit 5
 exit "$rc"''')
    change(' k -n "$where" wait --for=condition=Ready', ' detail=wait-$who\n k -n "$where" wait --for=condition=Ready')
    change(' identity "$who" >', ' detail=identity-$who\n identity "$who" >')
    change(' jq -e --arg i "$img"', ' detail=runtime-$who\n jq -e --arg i "$img"')
    change(' for _ in {1..18};do',' detail=baseline-$who\n for _ in {1..18};do')
    change('then return 0;fi\n   sleep .45','then detail=check;return 0;fi\n   sleep .45')
    return src.encode()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--out",type=Path,required=True)
    opt=p.parse_args()
    material=build()
    with opt.out.open("xb") as f:f.write(material)
    print(sha256(material).hexdigest())
