"""Scoped overlay of the published direct88 P1/P4 adapter. No cluster API."""
import csv
import hashlib
import json
import re
from pathlib import Path

HERE=Path(__file__).resolve().parent
PARENT=HERE.parent/"p14"
STRATUM="direct-p14-rs-observed-1"
PRIOR="2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7"
sha=lambda b:hashlib.sha256(b).hexdigest()


def need(ok,name):
    if not ok:
        raise ValueError(name)


def pin(s):
    need(type(s) is str and re.fullmatch("[a-f0-9]{64}",s),"digest")
    return s


def lock():
    for name,value in json.loads((HERE/"parent.json").read_bytes()).items():
        path=HERE.parents[1]/"first/spool/dual.py" if name=="dual.py" else PARENT/name
        need(sha(path.read_bytes())==value,"drift-"+name)
    return {f:sha((HERE/f).read_bytes()) for f in ("barrier.go","barrier_test.go","order.patch","Dockerfile","parent.json")}


def baseline(unit):
    with (HERE.parent/"p14.csv").open(newline="",encoding="utf-8-sig") as file:
        rows=[r for r in csv.DictReader(file) if r["unit"]==unit]
    need(len(rows)==1 and rows[0]["status"]=="failed" and int(rows[0]["replacements"])>0,
         "requires-verified-replacement")
    return pin(rows[0]["raw_sha256"])


def replace_once(txt,old,new):
    need(txt.count(old)==1,"overlay-drift")
    return txt.replace(old,new)


def sources(binary):
    pin(binary)
    need(binary!=PRIOR,"unmodified-operator")
    src={k:(PARENT/k).read_text(encoding="utf-8") for k in ("observer.py","collect.py","render.py","workload.py","replay.py","emit.py")}
    txt=replace_once(src["collect.py"],PRIOR,binary)
    txt=replace_once(txt,'prefix="p14/"','prefix="p14fix/"')
    txt=replace_once(txt,'                    if b"trg31_decision" in line:', '''                    if b"trg31_scale_fence" in line:
                        self.data.setdefault("fences",[]).append([stamp(),line.decode("utf8","replace")])
                    if b"trg31_decision" in line:''')
    compile(txt,"collect.py","exec")
    src["collect.py"]=txt
    src["dual.py"]=replace_once((HERE.parents[1]/"first/spool/dual.py").read_text(encoding="utf-8"),'startswith("q1/")','startswith("p14fix/")')
    return src


def apply(bundle,image,binary,previous):
    proof=lock()
    cfg,=[x for x in bundle["items"] if x["kind"]=="ConfigMap" and x["metadata"]["namespace"]=="trg-q1"]
    pod,=[x for x in bundle["items"] if x["kind"]=="Pod" and x["metadata"]["namespace"]=="trg-q1"]
    p=json.loads(cfg["data"]["input.json"])
    need(p["attempt"].startswith("fx") and previous!=p["attempt"] and
         re.fullmatch("[a-z][a-z0-9-]{1,30}[a-z0-9]",previous),"separate-stratum")
    need(not p["retry_of"] or p["retry_of"].startswith("fx"),"retry-of-unrelated")
    container,=pod["spec"]["containers"]
    need(container["image"]==p["operator"] and p["version"]=="direct-p14-2","template")
    p.update(version=STRATUM,baseline=previous,baseline_raw_sha256=baseline(p["unit"]),patch=proof,
             fixed_binary=pin(binary),collector_image=p["registry"]+"/trg/p14fix@sha256:"+pin(image))
    container["image"]=p["collector_image"]
    src=sources(binary)
    p["scripts"]={k:sha(v.encode()) for k,v in src.items()}
    cfg["data"]={**src,"input.json":json.dumps(p,sort_keys=True,separators=(",",":"))}
    return bundle

