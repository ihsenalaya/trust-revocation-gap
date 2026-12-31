"""Offline checks over the two captured parents plus non-acquisition fixtures."""
from pathlib import Path
import argparse
import re
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import edition as E
import build

def expect_refusal(f):
    try:f()
    except ValueError:return
    raise AssertionError("unexpected acceptance")

def run_test(opt):
    a,b=opt.parents
    parents=E.parents([a,b],opt.aks)
    expect_refusal(lambda:E.parents([b,a],opt.aks))
    assert parents["nv32h-01-1-r1"]["retry_of"] is None
    assert parents["nv32h-01-2-r1"]["retry_of"]==E.ARCHIVES[1]
    contract=E.decode(build.plan())
    for i,old in enumerate(E.P.H.positions()):
        assert contract["positions"][i]==dict(old,id=old["id"]+("-r1" if i<2 else ""))
    assert contract["profile"]==E.P.H.PROFILE
    for name,pin,source in (("http",build.HTTP,opt.http_parent),("control",build.CONTROL,opt.control_parent)):
        if not source:continue
        data=build.build(source,name)
        assert E.sha(build.sums(data))!=pin
        if name=="http":
            assert (source/"web.go").read_bytes()==data["web.go"]
            assert (source/"Dockerfile").read_bytes()==data["Dockerfile"]
            assert (source/"scoped.go").read_bytes()==data["scoped.go"].replace(b'-r1"',b'"')
        else:
            assert data[build.NV+"adapter/decision.go"]==(source/(build.NV+"adapter/decision.go")).read_bytes()
            assert data[build.NV+"http_plan.json"]==build.plan()
    http="sha256:"+"d"*64
    control="sha256:"+"c"*64
    expect_refusal(lambda:E.assemble(parents,control,E.L.IMAGE))
    expect_refusal(lambda:E.assemble(parents,E.L.CONTROL,http))
    files=E.assemble(parents,control,http)
    assert b"delete --raw" not in files["live/preserve.sh"]
    assert b'ValidateSet("preserve","verify")' in files["live/retire.ps1"]
    assert b'count_towards_pairs=False,count_towards_r1=True' in files["live/pair.py"]
    assert b'old_event,revoked=withdrawal' in files["http_review.py"]
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        tmp=Path(tmp)
        stage=tmp/"edition"
        E.write(stage,files)
        live=stage/"experiments/trg-3-2-aks/neuvector/live"
        def generate(name,phase,success):
            out=tmp/"run"
            result=subprocess.run([sys.executable,"-I","-B",str(live/"series.py"),
                "--phase",phase,"--campaign","offline-test","--run",name,
                "--nodes","aks-first","aks-second","--registry","lab.azurecr.io",
                "--http",http,"--out",str(out/name)],capture_output=True)
            assert (result.returncode==0)==success
            if not success:
                assert not (out/name).exists()
                return
            doc=E.decode((out/name/"case.json").read_bytes())
            assert doc["run"]==name==doc["position"]["id"]
            assert doc["lineage"]==parents[name] and doc["controlImage"].endswith(control)
            assert doc["leaf"].endswith(http)
            assert [r["metadata"]["name"] for r in doc["setup"] if r["kind"]=="ConfigMap"]==[name]
            assert [rule["resourceNames"] for r in doc["setup"] if r["kind"]=="Role"
                and r["metadata"]["namespace"]=="trg31-hc-u" for rule in r["rules"]
                if "configmaps" in rule["resources"]]==[[name]]
            script=(out/name/"run.sh").read_text()
            assert script.count("epoch=$((epoch+(4-(epoch-origin)%4)%4))")==1
            assert 'nv32h-0[1-8]-[12]' not in script
            if opt.wsl:
                for k in ("run.sh","cleanup.sh"):
                    subprocess.run(["wsl","--","bash","-n"],input=(out/name/k).read_bytes(),check=True)
            return script
        (tmp/"run").mkdir()
        for name in [*build.RUNS,"nv32h-01-2-r2","nv32h-05-2"]:
            generate(name,"comparison",False)
        generate("nv32h-01-1-r1","qualification",False)
        s=[generate(r+"-r1","comparison",True) for r in build.RUNS]
        assert s[0]==s[1]
        subprocess.run([sys.executable,"-I","-B","-c",'''
import sys
from pathlib import Path
sys.path.insert(0,".")
import pair as p
assert p.pack(p.H.plan())+b"\\n"==Path("../http_plan.json").read_bytes()
p.R.reader(Path(sys.argv[1]))
for run in ("nv32h-01-1","nv32h-01-2"):
    try:p.L.archive(b"","0"*64,run)
    except ValueError as ex:assert str(ex)=="archive"
    else:raise AssertionError
''',str(opt.aks.resolve())],cwd=live,check=True)
        if opt.wsl:
            d=tmp/"mounted"
            d.mkdir()
            for k,v in E.L.bridge.content().items():
                if "/" not in k:(d/k).write_bytes(v)
            for k in ("relay.py","authorize.py"):
                (d/k).write_bytes((E.NV/"live"/k).read_text(encoding="utf8").encode())
            payload=files["live/actuator.py"].decode().split("def series(")[0]
            text=payload.replace('"/program"','str(__import__("pathlib").Path(sys.argv[2]).resolve())')
            text+='''
assert A.Bridge("nv32h-01-2-r1",{},"aks-01",None,None,None).actions==("withdraw","restore")
for r in ["nv32h-01-1-r1","nv32h-01-2"]:
    try:A.Bridge(r,{},"aks-01",None,None,None)
    except ValueError: pass
    else: raise AssertionError("foreign operation")
'''
            cmd=["wsl","--","python3","-I","-B","-","nv32h-01-2-r1",tmp.name+"/mounted"]
            subprocess.run(cmd,input=text.encode(),cwd=HERE,check=True)
            with (d/"plan.py").open("ab") as f:f.write(b"\n")
            result=subprocess.run(cmd,input=text.encode(),cwd=HERE,capture_output=True)
            assert result.returncode!=0 and b"mounted_source" in result.stderr
    print("R1 standalone replay, lineage, physical names, renderer and negative checks OK")
    if opt.wsl:print("Bash syntax and offline receiver authorization checks OK")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--parents",nargs=2,type=Path,required=True)
    p.add_argument("--aks",type=Path,required=True)
    p.add_argument("--http-parent",type=Path)
    p.add_argument("--control-parent",type=Path)
    p.add_argument("--wsl",action="store_true")
    run_test(p.parse_args())
