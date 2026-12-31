"""Local-only checks on the two namesets and on grant selection. No API credentials."""
from pathlib import Path
import argparse
import re
import subprocess
import sys
import tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import edition2 as F
import edition as E
import build2
from check import expect_refusal

def shell(script,cwd):
    args=["wsl","--","bash","-s"] if sys.platform=="win32" else ["bash","-s"]
    assert cwd.parent==HERE and re.fullmatch(r"tmp[a-z0-9_]+",cwd.name)
    prefix='cd '+cwd.name+' || exit 3\nexport PATH="$HOME/.local/bin:$PATH"\n'
    subprocess.run(args,cwd=HERE,check=True,input=(prefix+script).encode())

def check_watch(root):
    source=(E.NV/"live/grant_watch.sh").read_text()
    source=source[source.index("probe_latest(){"):]
    cmd="set -euo pipefail\n"+source+"\n"+(HERE/"next.sh").read_text()+r'''
command -v jq >/dev/null
run=case
journal=unit
sys=lab
mkdir "$run"
utcus(){ printf '%s\n' 2200000; }
begin=50000000
choose_limit=3000000
sample(){
 jq -nc --arg name "$run" --argjson version "$1" --arg uid "$2" '
   {metadata:{uid:$uid,namespace:"lab",name:$name},data:{record:({State:"TRUSTED",Generation:3,Version:$version}|tojson)}}'
}
touch "$run/probe-grants.jsonl"
sample 1100000000 unit > "$run/probe-seed.json"
next_candidate |jq -e '.data.record|fromjson|.Version==1100000000' >/dev/null
sample 1099999000 unit > "$run/probe-seed.json"
line=$(sample 1700000000 unit | jq -c '{type:"MODIFIED",object:.}')
printf '%s' "$line" > "$run/probe-grants.jsonl"
( sleep .07; printf '\n' >> "$run/probe-grants.jsonl" ) &
writer=$!
next_candidate |jq -e '.data.record|fromjson|.Version==1700000000' >/dev/null
wait "$writer"
jq -se 'length==3 and .[0].age_us==1100000 and .[1].age_us==1100001 and .[2].age_us==500000' "$run/probe-screen.jsonl" >/dev/null
sample 1800000000 foreign | jq -c '{type:"MODIFIED",object:.}' >> "$run/probe-grants.jsonl"
if next_candidate;then exit 2;fi
choose_limit=2200000
if next_candidate;then exit 3;fi
'''
    shell(cmd,root)

def run(opt):
    candidates=F.links([opt.preflight])
    expect_refusal(lambda:F.links([opt.preflight,opt.preflight]))
    assert len(candidates)==14
    assert {k:v["retry_of"] for k,v in candidates.items() if v["retry_of"]}=={F.FST+"-r2":F.ARCHIVE}
    assert E.decode(build2.plan())["profile"]==E.P.H.PROFILE
    for p,o in zip(E.decode(build2.plan())["positions"],E.P.H.positions(),strict=True):
        assert p==dict(o,id=o["id"]+"-r2")
    for kind,src in (("http",opt.http_parent),("control",opt.control_parent)):
        if not src:continue
        files=build2.context(src,kind)
        if kind=="http":
            assert files["web.go"]==(src/"web.go").read_bytes()
            assert files["scoped.go"].replace(b'-r2"',b'"')==(src/"scoped.go").read_bytes()
        else:
            assert files[build2.NV+"adapter/decision.go"]==(src/(build2.NV+"adapter/decision.go")).read_bytes()
    ctrl,http=("sha256:"+k*64 for k in "cd")
    data=E.assemble(candidates,ctrl,http,v2=True)
    with tempfile.TemporaryDirectory(dir=HERE) as name:
        root=Path(name)
        stage=root/"edition"
        E.write(stage,data)
        live=stage/"experiments/trg-3-2-aks/neuvector/live"
        if opt.shell:check_watch(root)
        code='''
from pathlib import Path
import sys
sys.path.insert(0,".")
import pair as p,series,arm
sys.path.insert(0,"..")
import cadence
arm.HOST_TELEMETRY=True
assert p.pack(p.H.plan())+b"\\n"==Path("../http_plan.json").read_bytes()
for pos in p.H.positions():
    run=pos["id"]
    try:
        doc=arm.project(run,["aks-first","aks-second"],"lab.azurecr.io",p.L.IMAGE,"comparison","test")
    except ValueError:
        assert pos["pair"]==1
        continue
    assert pos["pair"] in range(2,9) and doc["position"]==pos and doc["run"]==run
    assert doc["lineage"]["source_run"]==run[:-3]
    assert doc["leaf"].endswith(p.L.IMAGE)
    assert doc["controlImage"].endswith(p.L.CONTROL)
    assert [r["metadata"]["name"] for r in doc["setup"] if r["kind"]=="ConfigMap"]==[run]
'''
        subprocess.run([sys.executable,"-I","-B","-c",code],cwd=live,check=True)
        for j in (1,2):
            out=root/str(j)
            subprocess.run([sys.executable,"-I","-B",str(live/"series.py"),
                "--run",f"nv32h-02-{j}-r2","--nodes","aks-first","aks-second",
                "--phase","comparison","--campaign","offline-test","--registry","lab.azurecr.io",
                "--http",http,"--out",str(out)],stdout=subprocess.DEVNULL,check=True)
            script=(out/"run.sh").read_text()
            assert "age_us<=1100000" in script and 'a=$(probe_latest)' in script
            assert 'candidate=$(next_candidate) || return 4' in script
            assert 'if [[ -n '+chr(36)+'{4:-} ]];then a=$4' in script
            assert '(.data.record' in script
            if opt.shell:
                argv=["wsl","--","bash","-n"] if sys.platform=="win32" else ["bash","-n"]
                subprocess.run(argv,cwd=HERE,check=True,input=script.encode())
    print("R2 eligibility, physical names, matching conditions and reader checks OK")
    if opt.shell:print("Bash syntax, exact freshness boundary, partial line, changed UID and timeout OK")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--preflight",type=Path,required=True)
    for k in ("http","control"):p.add_argument("--"+k+"-parent",type=Path)
    p.add_argument("--shell",action="store_true")
    run(p.parse_args())
