"""Render one private P14/3.2 B run. No cluster calls. No signing material."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context

CASES=("p1-long-01","p1-long-02","p1-long-04","p4-b01-default","p4-b05-sigterm")
# Additional cases only have a measured 3.1 baseline, never a P14Fix observation.
NEW_CASES={
    "p1-long-05":"fc4f887c356ab55ff7c9b2cf1c44b3fe8a44ca11b8d4c216b7ad47de77826c5d",
    "p1-long-06":"5831ea379e4c23ec4c01cb226581bddab6e3bc68d4cd7a3d1549ec56f96cacc3",
    "p1-long-07":"684dd3308ff7d539576c123ae604dd36e20de90523983a5e591a4d88edaedda3",
    "p4-b11-grace0":"1384f54163018c99c81fe1c51b674e32b40aa63ffe451d38cf0de2074f11b673",
}
CASES+=tuple(NEW_CASES)
STRATUM="p1432-rs-journal-b-v1"
ATTEMPT=r"v32[a-z0-9-]{1,24}[a-z0-9]"
UUID=r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
NS="trg31-hc-a"
LABEL="trg32.io/p14"
RBAC="rbac.authorization.k8s.io/v1"


def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parent(root):
    folder=root/"direct88/p14fix"
    lib=module(folder/"fixlib.py","fixlib")
    lib.lock()
    sys.modules["fixlib"]=lib
    return lib,module(folder/"audit.py","p14fix_audit")


def prior(lib,unit):
    lib.need(unit in CASES,"not-a-p14-counterexample")
    if unit in NEW_CASES:
        lib.need(lib.baseline(unit)==NEW_CASES[unit],"extension-baseline")
        return None
    with (lib.HERE/"resultats.csv").open(newline="",encoding="utf-8-sig") as f:
        row,=[r for r in csv.DictReader(f) if r["unit"]==unit]
    lib.need(row["baseline_raw_sha256"]==lib.baseline(unit) and row["stratum"]==lib.STRATUM,"baseline")
    return lib.pin(row["raw_sha256"])


def code(lib,binary):
    files=lib.sources(binary)
    change=lib.replace_once
    collect=files["collect.py"]
    helper=(HERE/"runtime32.py").read_text(encoding="utf-8")
    popen='''self.proc=subprocess.Popen([str(binary),"--leader-elect=false","--max-concurrent-reconciles=1",
            "--metrics-bind-address=127.0.0.1:18771","--health-probe-bind-address=127.0.0.1:18772"],
            cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)'''
    for old,new in [
        ('prefix="p14fix/"','prefix="p1432/"'),
        ('class Trial:',helper+'\n\nclass Trial:'),
        ('reason="TRG31 laboratory"','reason=self.reason+("revoke" if state=="revoked" else ("renew" if self.granted else "grant"))'),
        ('def start_controller(self):','def start_controller(self):\n        signing_key=begin32(self)'),
        (popen,'self.proc=start32(self,signing_key,binary,env)'),
        ('if b"trg31_scale_fence" in line:', '''if b"trg32_journal_commit" in line:
                        self.data["commits32"].append([stamp(),json.loads(line)])
                    if b"trg31_scale_fence" in line:'''),
        ('        patch=[dict(op="test",path="/metadata/uid"', '''        with self.lock:
            self.granted=True
        patch=[dict(op="test",path="/metadata/uid"'''),
        ('        return evaluate(data)','        data["terminal32"]=snapshot32(self)\n        return evaluate(data)')]:
        collect=change(collect,old,new)
    compile(collect,"collect.py","exec")
    files["collect.py"]=collect
    files["dual.py"]=change(files["dual.py"],'startswith("p14fix/")','startswith("p1432/")')
    return files


def journal(name):
    meta=dict(namespace=NS,name=name,labels={LABEL:name})
    role=dict(apiVersion=RBAC,kind="Role",metadata=meta,
              rules=[dict(apiGroups=[""],resources=["configmaps"],resourceNames=[name],verbs=["get","update"])])
    grant=dict(apiVersion=RBAC,kind="RoleBinding",metadata=meta,
               roleRef=dict(apiGroup="rbac.authorization.k8s.io",kind="Role",name=name),
               subjects=[dict(kind="ServiceAccount",namespace="trg-q1",name="q1-collector")])
    seed=dict(apiVersion="v1",kind="ConfigMap",metadata=meta,data={"bootstrap":"trg32/v1"})
    return [seed,role,grant]


def render(root,image,binary,cluster,ns,tail,stdin):
    lib,_=parent(root)
    lib.need(re.fullmatch(UUID,cluster) and re.fullmatch(UUID,ns) and ns!=cluster,"namespace-uid")
    lib.pin(binary)
    lib.pin(image)
    raw=subprocess.check_output([sys.executable,"-I","-B",str(lib.PARENT/"render.py"),"run",*tail],input=stdin)
    bundle=json.loads(raw)
    cfg,=[x for x in bundle["items"] if x["kind"]=="ConfigMap" and x["metadata"]["namespace"]=="trg-q1"]
    pod,=[x for x in bundle["items"] if x["kind"]=="Pod" and x["metadata"]["namespace"]=="trg-q1"]
    p=json.loads(cfg["data"]["input.json"])
    lib.need(re.fullmatch(ATTEMPT,p["attempt"]) and (not p["retry_of"] or re.fullmatch(ATTEMPT,p["retry_of"])),"attempt")
    name="p14-"+p["attempt"]
    container,=pod["spec"]["containers"]
    lib.need(container["image"]==p["operator"] and p["version"]=="direct-p14-2" and
             pod["metadata"]["name"]==name==cfg["metadata"]["name"],"template")
    p.update(version=STRATUM,prior=prior(lib,p["unit"]),baseline_raw_sha256=lib.baseline(p["unit"]),
             cluster_uid=cluster,namespace_uid=ns,fixed_binary=binary,build_inputs=context.materialize(root,None),
             patch=lib.lock(),collector_image=p["registry"]+"/trg/p1432@sha256:"+image)
    container["image"]=p["collector_image"]
    src=code(lib,binary)
    p["scripts"]={k:lib.sha(v.encode()) for k,v in src.items()}
    cfg["data"]={**src,"input.json":json.dumps(p,sort_keys=True,separators=(",",":"))}
    bundle["items"][:0]=journal(name)
    return bundle


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--aks-root",type=Path,default=context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        parser.add_argument("--"+name,required=True)
    opt,tail=parser.parse_known_args()
    result=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(result,separators=(",",":")))

