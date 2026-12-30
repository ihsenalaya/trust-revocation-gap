"""Offline AKS overlay, zero replicas only. No cluster calls, fetching or image execution."""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import prepare as p
from audit_probe import objpairs

AKS=ROOT.parents[1]
PARENT="19d3b7bb60a951c29bf20e89963715da3588b602"
SOURCE="experiments/trg-3-1-ingressnightmare-blue-green/"
LOCK={
    "bgimage/overlay.py":"ad98946bcd1a76f226ea2b1a2cc9c6496a0f66b3177164b4f8a7dbc25de1d886",
    "bgimage/fetch.py":"d431fede9287e25bef1da9f86c22186232a48cb4da8cc541a71c5f36c6a99598",
    "bgimage/inputs.sha256":"70d29fdca39aeb0cef066827c89644c152d3299c4ff129c6e299cc30a6c9f529",
    "evidence/blue-preflight.json":"ee5669fe2f3770477dd8cbd4f4547312d31248d9b3ed6c46fdb4b35ccff9aca4"}
DIGEST=lambda b:hashlib.sha256(b).hexdigest()


def read_git(repo,names):
    """Only listed public blobs and only if present locally."""
    keys=[PARENT+":"+n for n in names]
    raw=subprocess.check_output(["git","-C",str(repo),"cat-file","--batch"],
        input="".join(k+"\n" for k in keys).encode("ascii"),
        env={**os.environ,"GIT_NO_LAZY_FETCH":"1","GIT_OPTIONAL_LOCKS":"0","GIT_NO_REPLACE_OBJECTS":"1"})
    out={}
    for path in names:
        header,sep,rest=raw.partition(b"\n")
        p.need(sep and re.fullmatch(rb"[0-9a-f]{40} blob [0-9]+",header),"missing Git blob "+path)
        size=int(header.split()[2])
        p.need(len(rest)>size and rest[size]==10 and size<=4*1024*1024,"git-size")
        out[path],raw=rest[:size],rest[size+1:]
    p.need(not raw,"git-trailing")
    return out


def checked(repo):
    for path,h in LOCK.items():
        p.need(DIGEST((AKS/path).read_bytes())==h,path)
    # Only import the local hash-checked source transformer. Do not call fetch().
    sys.path.insert(0,str(AKS/"bgimage"))
    import overlay
    for mod in (overlay,overlay.fetch):
        p.need(Path(mod.__file__).resolve()==AKS/"bgimage"/(mod.__name__+".py"),"overlay-source")
    p.need(overlay.fetch.PARENT==PARENT and overlay.fetch.REFERENCE==SOURCE,"parent")
    files=overlay.fetch.entries((AKS/"bgimage"/"inputs.sha256").read_text())
    p.need(len(files)==29,"parent input count")
    source=read_git(repo,[SOURCE+f for f in files])
    for f,h in files.items():
        p.need(DIGEST(source[SOURCE+f])==h,f)
    op=overlay.fetch.entries(source[SOURCE+"control/base.sha256"].decode(),operator=True)
    p.need(len(op)==9,"operator count")
    opfiles=read_git(repo,["operator/"+f for f in op])
    for f,h in op.items():
        p.need(DIGEST(opfiles["operator/"+f])==h,f)
    pins={}
    for side,v,manifest in (("blue","1.12.0",overlay.BLUE),("green","1.12.1",overlay.GREEN)):
        root=SOURCE+"provenance/v"+v
        fileset=read_git(repo,[root+s for s in (".json",".index.json",".amd64.json")])
        receipt=json.loads(fileset[root+".json"])
        index=json.loads(fileset[root+".index.json"])
        doc=json.loads(fileset[root+".amd64.json"])
        candidates=[m["digest"] for m in index["manifests"] if m.get("platform",{}).get("os")=="linux" and
                    m["platform"]["architecture"]=="amd64"]
        p.need(receipt["version"]=="v"+v and receipt["index"]=="sha256:"+DIGEST(fileset[root+".index.json"])
            and candidates==[receipt["manifest"]] and receipt["manifest"]=="sha256:"+manifest
            and manifest==DIGEST(fileset[root+".amd64.json"]) and doc["config"]["digest"]==receipt["config"]
            and [r["digest"] for r in doc["layers"]]==receipt["layers"] and receipt["all_layers_checked"] is True
            and receipt["signature_scope"]=="upstream OCI index" and receipt["cosign"]["code"]==0 and
            receipt["cosign"]["rekor_bundle"] is True,"historical provenance")
        pins[side]="/trg/ingress-nginx/controller@"+receipt["manifest"]
    images=json.loads((AKS/"evidence/blue-preflight.json").read_bytes())["output"]["images"]
    p.need(len(images)==4,"ACR evidence")
    for x in images:
        repo=x["repository"]
        k=repo.removeprefix("trg/bg-")
        p.need(repo=="trg/bg-"+k and k in ("control","agent","gate","bench") and k not in pins and
          x["platform"]=="linux/amd64" and re.fullmatch("sha256:[0-9a-f]{64}",x["manifest"]),"ACR receipt")
        pins[k]="/"+repo+"@"+x["manifest"]
    return source,pins,overlay


def render(repo,registry,c):
    p.need(set(c)=={"run","arm","blue_ca","green_ca","guard_ca","key"},"public configuration only")
    p.need(re.fullmatch(r"trg31[a-z0-9]+[.]azurecr[.]io",registry) and
           re.fullmatch("[a-z][a-z0-9-]{1,28}[a-z0-9]",c["run"]),"scope")
    p.need(base64.b64decode(c["key"],validate=True)!=bytes(32),"invalid public key")
    source,pins,overlay=checked(repo)
    cfg=dict(c,**{k:registry+s for k,s in pins.items()})
    old_path=sys.path[:]
    old_registry=os.environ.get("TRG_BG_REGISTRY")
    p.need("control" not in sys.modules and "control.render" not in sys.modules,"renderer namespace")
    with tempfile.TemporaryDirectory(dir=ROOT,prefix=".render-") as tmp:
        base=Path(tmp)
        for folder in ("deploy","control"):
            (base/folder).mkdir()
            (base/folder/"__init__.py").write_bytes(b"")
            for name in ("render.py","test_render.py"):
                (base/folder/name).write_bytes(source[SOURCE+folder+"/"+name])
        overlay.adapt_render(base)
        try:
            os.environ["TRG_BG_REGISTRY"]=registry
            module=runpy.run_path(str(base/"deploy"/"render.py"))
            p.need(Path(sys.modules["control.render"].__file__).resolve()==base/"control"/"render.py","renderer")
            objects=module["render"](cfg)
        finally:
            sys.path[:]=old_path
            for key in ("control.render","control"):
                sys.modules.pop(key,None)
            if old_registry is None:
                os.environ.pop("TRG_BG_REGISTRY",None)
            else:
                os.environ["TRG_BG_REGISTRY"]=old_registry
    return split(objects,cfg)


def split(objects,c):
    groups={"standby":[],"deferred":[]}
    seen=set()
    for doc in objects:
        kind,m=doc["kind"],doc["metadata"]
        ns,name=m.get("namespace"),m["name"]
        p.need((kind,ns,name) not in seen and m["labels"][p.RUN]==c["run"] and
           ns in (None,p.LAB,p.SYS),"scope")
        seen.add((kind,ns,name))
        if kind=="Namespace":
            continue
        if kind=="ServiceAccount":
            doc["automountServiceAccountToken"]=False
        if kind in ("Deployment","DaemonSet"):
            tpl=doc["spec"]["template"]
            spec=tpl["spec"]
            labels=tpl["metadata"]["labels"]
            labels.update({p.RUN:c["run"],p.ROLE:name})
            p.need(spec["serviceAccountName"]==name and not spec.get("hostNetwork") and
                   not spec.get("hostIPC") and not spec.get("hostPID") and
                   spec["nodeSelector"]=={"trg31.io/disposable":"true","kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"},"isolation")
            spec["enableServiceLinks"]=False
            if kind=="Deployment":
                doc["spec"]["replicas"]=0
            else:
                p.need(ns==p.SYS and name=="agent","agent")
                spec["automountServiceAccountToken"]=True
            container,=spec["containers"]
            key={"controller":"control","guard":"control","proxy":"bench","backend":"bench"}.get(name,name)
            p.need(container["image"]==c[key] and container["imagePullPolicy"]=="IfNotPresent","pin")
            if name=="blue":
                init,=spec["initContainers"]
                p.need(init["image"]==c["gate"] and init["name"]=="trg31-gate" and init["volumeMounts"][0]["readOnly"],"gate")
            else:
                p.need(not spec.get("initContainers"),"unexpected init")
            if ns==p.LAB:
                p.need(spec["automountServiceAccountToken"]==(name in ("blue","green")),"token")
        if kind=="Service":
            s=doc["spec"]
            p.need(s["type"]=="ClusterIP" and not s.get("externalIPs"),"exposure")
            s["selector"][p.RUN]=c["run"]
            if name.endswith("-validation"):
                p.need(s["ports"][0]["targetPort"]==8443 and s["ports"][0]["port"]==443,"webhook port")
        if kind=="ValidatingWebhookConfiguration":
            hook,=doc["webhooks"]
            p.need(hook["namespaceSelector"]=={"matchLabels":{"kubernetes.io/metadata.name":p.LAB}}
                   and hook["failurePolicy"]=="Fail","admission scope")
        if kind in ("RoleBinding","ClusterRoleBinding"):
            p.need(all(q["kind"]=="ServiceAccount" and q["namespace"] in (p.LAB,p.SYS)
                    for q in doc["subjects"]),"subjects")
        # No auth grants, watches, admission changes, agent or reconciler side effects in standby.
        safe=kind in ("Deployment","ServiceAccount","ConfigMap","Service")
        groups["standby" if safe else "deferred"].append(doc)
    for k in ("blue","green","proxy","backend"):
        p.need(("Deployment",p.LAB,k) in seen,"missing workload")
    return groups


def accounts(repo,run):
    p.need(re.fullmatch("[a-z][a-z0-9-]{1,28}[a-z0-9]",run),"scope")
    source,_,_=checked(repo)
    p.need(b"obj('v1','ServiceAccount',NS,k)for k in ('blue','green','backend','proxy')" in
           source[SOURCE+"deploy/render.py"],"accounts")
    return [dict(apiVersion="v1",kind="ServiceAccount",automountServiceAccountToken=False,
                 metadata=dict(namespace=p.LAB,name=k,labels={p.RUN:run}))
            for k in ("blue","green","backend","proxy")]


def main():
    arg=argparse.ArgumentParser()
    arg.add_argument("stage",choices=["pins","accounts","standby","review"])
    arg.add_argument("--repo",type=Path,required=True)
    arg.add_argument("--registry")
    arg.add_argument("--run")
    a=arg.parse_args()
    if a.stage=="accounts":
        p.need(a.run,"run")
        result=dict(apiVersion="v1",kind="List",items=accounts(a.repo,a.run))
    elif a.stage=="pins":
        _,pins,_=checked(a.repo)
        result={"parent":PARENT,"images":pins,"historical_cosign_scope":"upstream OCI index",
             "lab_signatures":"NOT_CHECKED","deployed":"NOT_CHECKED"}
    else:
        p.need(a.registry,"registry required")
        d=render(a.repo,a.registry,json.loads(sys.stdin.buffer.read(),object_pairs_hook=objpairs))
        if a.stage=="review":
            result=dict(d,parent=PARENT,activation="NOT_AUTHORIZED_BY_RENDER")
        else:
            result=dict(apiVersion="v1",kind="List",items=d["standby"])
    print(json.dumps(result,sort_keys=True,separators=(",",":")))


if __name__=="__main__":
    main()
