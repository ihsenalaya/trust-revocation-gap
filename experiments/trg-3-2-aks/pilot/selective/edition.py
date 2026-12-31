"""Freeze and check the health builder's HTTP05 edition offline. No cluster calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
BUILD="41921c97c7c8e831adf9e936975502118300c4da1928a421e03b21fb5ca314d0"
VERIFIER="trg-3-1-ebpf-enforcement/lecture/verifier"
PINS={
    VERIFIER+"/probe.py":"dc16b986378164cb33080a24e90dde45dc6aae34f0bf7f2c9dc799ef7d69f616",
    VERIFIER+"/evidence.py":"4c9e42223888cc181bf7da68313a953eac26c8dffe416bac009af111e1ddb7bf",
    VERIFIER+"/verify.py":"c6c8f73715eabd517530869a1aa0e61d4ccec7df55535c42da504849ae1871b2",
    "edition/neuvector/adapter/probe.py":"0cdc97e0c87818b965bcde0b1aecbee5a1afd9c9be54d07fddcf5b16a1f14bd8",
}
TESTS=("local_blocked","health_ok","other_port_blocked","stale_blocked")
def need(condition,message):
    if not condition:raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def source(path):
    need(not path.is_symlink() and path.is_file(),"missing source")
    return path.read_bytes().replace(b"\r\n",b"\n")

def check_sources(out):
    for path,pin in PINS.items():
        need(sha(source(out/path))==pin,"different dependency "+path)

def inventory(out):
    paths=sorted(p for top in (out/"edition",out/VERIFIER) for p in top.rglob("*") if p.is_file())
    need(all(not p.is_symlink() for p in paths),"unexpected link")
    return {p.relative_to(out).as_posix():sha(p.read_bytes()) for p in paths}

def syntax(body):
    prog=["wsl.exe","--","bash","-n"] if os.name=="nt" else ["bash","-n"]
    subprocess.run(prog,input=body,check=True)

def verify(out,aks,pins):
    edition=out/"edition"
    sys.path.insert(0,str(edition/"pilot/contribution/combined"))
    import review_combined as K
    import retirement,fetch
    C,V,B,L=K.C,K.V,K.B,K.L
    for mod in (K,C,V,B,L,retirement,fetch):
        need(edition in Path(mod.__file__).resolve().parents,"unexpected reader")
    need(V.ELF==pins["elf"] and B.HTTP==L.IMAGE==pins["http"],"replay digest")
    K.R.reader(aks)
    checker=source(edition/"kernel/check.sh")
    syntax(checker)
    need(pins["checker"].encode() in checker and pins["elf"].encode() in checker,"leaf")
    need(all(("$log."+key+"==true").encode() in checker for key in TESTS),"leaf coverage")
    # Execute only pure renderers and syntax checks. No rendered object or
    # invented qualification is written to the output directory.
    for mode in ("absent","passive"):
        for n,is_combined in ((1,False),(2,False),(1,True)):
            render=C.render if is_combined else B.render
            files=render("nv32h-01-"+str(n),["aks-smoke-a","aks-smoke-b"],"test.azurecr.io",
                "contrast-05-01"+("-c" if is_combined else ""),mode)
            script=files["run.sh"]
            syntax(script)
            doc=json.loads(files["case.json"])
            need(doc["leaf"].endswith("@"+pins["http"]) and doc["contrast"]["script_sha256"]==sha(script)
                 and doc["contrast"]["counted"] is False,"render digest")
            need(pins["checker"].encode() in script and pins["elf"].encode() in script,"qualification pins")
            need(all((".receipt."+key+"==true").encode() in script for key in TESTS),"qualification gates")
            need(pins["elf"].encode() in files["case.json"],"program pin")
            need(doc["contrast"]["treatment"]==(C.TREATMENT if is_combined else ("ebpf" if n==1 else "no-filter")),"arm")
    program=source(edition/"pilot/contribution/replay.py")
    need(pins["checker"].encode() in program and
         all(('r["'+k+'"] is True').encode() in program for k in TESTS),"replay gates")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out",type=Path,required=True,help="New private root, not an experiment directory")
    p.add_argument("--health",type=Path,default=ROOT/"neuvector/live/health")
    p.add_argument("--builder-sha256",default=BUILD)
    p.add_argument("--aks",type=Path,required=True)
    p.add_argument("--checker",required=True)
    p.add_argument("--http",required=True)
    p.add_argument("--elf",required=True)
    p.add_argument("--check",action="store_true")
    p.add_argument("--lock-sha256")
    a=p.parse_args()
    os.umask(0o077)
    out=a.out.resolve()
    need(ROOT!=out and ROOT not in out.parents,"use a private directory outside the experiment")
    pins=dict(checker=a.checker,http=a.http,elf=a.elf,builder=a.builder_sha256)
    need(all(re.fullmatch("sha256:[0-9a-f]{64}",v) for v in (a.checker,a.http)) and
         all(re.fullmatch("[0-9a-f]{64}",v) for v in (a.elf,a.builder_sha256)) and
         len({a.checker[7:],a.http[7:],a.elf})==3,"pins")
    index=out/"HTTP05.lock.json"
    if not a.check:
        builder=a.health.resolve()/"build.py"
        need(sha(source(builder))==pins["builder"],"review health/build.py and supply --builder-sha256")
        out.mkdir(mode=0o700,exist_ok=False)
        subprocess.run([sys.executable,"-I","-B",builder,"edition",out,"--root",ROOT,
                        "--checker",a.checker,"--http",a.http,"--elf",a.elf],check=True,stdout=subprocess.PIPE)
    check_sources(out)
    lock=dict(study="HTTP05",pins=pins,files=inventory(out))
    blob=(json.dumps(lock,sort_keys=True,indent=2)+"\n").encode()
    if a.check:need(index.read_bytes()==blob,"edition changed")
    if a.lock_sha256:need(sha(blob)==a.lock_sha256,"freeze digest")
    verify(out,a.aks.resolve(),pins)
    if not a.check:
        with index.open("xb") as f:f.write(blob)
    need(inventory(out)==lock["files"],"edition drift")
    print(sha(blob),"HTTP05.lock.json")

if __name__=="__main__":main()
