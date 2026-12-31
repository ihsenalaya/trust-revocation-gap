"""CLI on synthetic JSON only. No cluster calls. No measured result is generated."""
from pathlib import Path
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE=Path(__file__).resolve().parent
def uid(k):return str(uuid.uuid5(uuid.NAMESPACE_DNS,k))
def read(p):return json.loads(Path(p).read_text())
def write(p,x):Path(p).write_text(json.dumps(x))
def output(x):print(json.dumps(x))
def fake():
    args=sys.argv[1:]
    if args[0].startswith("--request-timeout"):args=args[1:]
    cfg=read("cfg.json")
    ns=""
    if args[0]=="-n":ns=args[1];args=args[2:]
    r=cfg["run"]
    op,k,*more=args
    def name(kind,n):return ns+"-"+kind+"-"+n
    if op=="create":
        if k=="secret":return output(dict(apiVersion="v1",kind="Secret",metadata={"name":more[1]}))
        obj=json.load(sys.stdin)
        if "--dry-run=server" in more:return print("dry")
        m=obj["metadata"]
        assert m["namespace"]==ns
        m["uid"]=uid(name(obj["kind"],m["name"]));m["resourceVersion"]="1"
        write(name(obj["kind"],m["name"]),obj)
        return output(obj)
    if op=="wait":return
    if op=="exec":
        if more[-1] in ("trusted","revoked"):
            Path("state").write_text(more[-1].upper())
        else:
            assert more[-1]=="publish"
            d=json.load(sys.stdin)
            assert d["TargetUID"]==uid(name("Pod",cfg["target"]+"-12345-xyz"))
        return
    if op=="patch":
        dep=read(name("Deployment",cfg["target"]))
        p=dep["spec"]["template"]
        m=p["metadata"];m.update(namespace=ns,name=cfg["target"]+"-12345-xyz",resourceVersion="1",
            ownerReferences=[dict(name="rs",kind="ReplicaSet",controller=True,uid=uid("rs"))])
        m["uid"]=uid(name("Pod",m["name"]))
        write(name("Pod",m["name"]),p)
        return
    if op=="logs":
        if k.endswith("-control"):output(dict(dummy="x"*320000))
        for ev in ("guard","start","apply","sealed"):output(dict(event=ev,state="REVOKED"))
        return
    assert op=="get",args
    if k=="namespace":return print(uid(more[0]))
    if k=="node":return output(dict(metadata=dict(uid=uid("node"),labels={"kubernetes.io/hostname":cfg["node"]}),
        status=dict(nodeInfo=dict(bootID=uid("boot"),architecture="amd64",operatingSystem="linux",containerRuntimeVersion="containerd://test"),
                    conditions=[dict(type="Ready",status="True")])))
    if k=="pods":
        return output({"items":[] if "-l" not in more else [read(name("Pod",cfg["target"]+"-12345-xyz"))]})
    n=more[0]
    if k=="cm":
        if n=="trustgap-controlled-evidence":return
        s=Path("state").read_text()
        rec=json.dumps(dict(Binding=dict(AssessmentUID=uid(cfg["ns"]+"-ArtifactTrustAssessment-"+cfg["ata"]),
            WorkloadUID=uid(cfg["ns"]+"-Deployment-"+cfg["target"]),Image=cfg["leaf"],Backend="C"),Generation=1,State=s))
        if n==r:return output(dict(metadata={"uid":uid(name("ConfigMap",r)),"resourceVersion":"1"},data=dict(record=rec)))
        if n=="trg31-anchor":return output(dict(metadata={"uid":uid("anchor")},data=dict(record=rec)))
        if n=="trg31-decision":
            return output(dict(metadata={"uid":uid("decision")},data=dict(assessmentUID=uid(name("ArtifactTrustAssessment",cfg["ata"])),
                workloadUID=uid(name("Deployment",cfg["target"])),image=cfg["leaf"],state=s,generation="1",operational="applied")))
    if k=="pod":
        p=read(name("Pod",n))
        p["spec"]["nodeName"]=cfg["node"]
        c=p["spec"]["containers"][0]
        cst=dict(containerID="containerd://"+"a"*64,restartCount=0,ready=True,imageID=c["image"])
        p["status"]=dict(phase="Running",containerStatuses=[cst],podIP="10.0.0.2",
             initContainerStatuses=[dict(cst,name="trg31-gate",state={"running":{}})] if "initContainers" in p["spec"] else [])
        return output(p)
    if k=="deployment":return output(read(name("Deployment",n)))
    if k=="rs":return output(dict(metadata=dict(uid=uid("rs"),ownerReferences=[dict(uid=uid(name("Deployment",cfg["target"])),controller=True)])))
    if k=="networkpolicy":
        if "-o" in more and "name" in more:return
        return output(dict(metadata=dict(ownerReferences=[dict(uid=uid(name("ArtifactTrustAssessment",cfg["ata"])))]),
            spec=dict(podSelector=dict(matchLabels={"trg31.io/target":cfg["target"]}),policyTypes=["Ingress","Egress"])))
    if k.startswith("artifacttrust"):return output(read(name("ArtifactTrustAssessment",n)))
    raise RuntimeError(args)

def tests():
    sys.path.insert(0,str(HERE))
    import render as r
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)
        for name in ("jq","openssl","tar","base64","cp","mkdir","sha256sum","mktemp","rmdir","rm","tail","cat"):
            (path/name).symlink_to(shutil.which(name))
        (path/"sleep").symlink_to("/bin/true")
        (path/"kubectl").write_text("#!/bin/sh\nexec "+sys.executable+" -I -B '"+str(Path(__file__).resolve())+"' \"$@\"\n")
        (path/"kubectl").chmod(0o700)
        doc=r.render("trg32-link-u-01","aks-test","test.azurecr.io","sha256:"+"b"*64)
        write(path/"cfg.json",doc)
        env=dict(PATH=str(path),NS_UID=uid(doc["ns"]),JOURNAL_NS_UID=uid(doc["sys"]),NODE_UID=uid("node"),
                 KUBE_SYSTEM_UID=uid("kube-system"),BOOT_ID=uid("boot"),TRG_MOCK="1")
        if "LD_LIBRARY_PATH" in os.environ:env["LD_LIBRARY_PATH"]=os.environ["LD_LIBRARY_PATH"]
        write(path/"leaf.json",dict(qualified=True,identity=dict(scope_verified=True,ns="trg31-hc-a",ns_uid=env["JOURNAL_NS_UID"],
            cluster=env["KUBE_SYSTEM_UID"],node_uid=env["NODE_UID"],boot=env["BOOT_ID"],worker=doc["node"],runtime="containerd://"+"b"*64,
            restarts=0,exit_code=0,phase="Succeeded",uid=uid("leaf"),image="sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc"),
            receipt=dict(pod=uid("leaf"),stage="attached_self_only",observed=True,trg31_ingress=True,trg31_egress=True,
                self_cgroup=99,object_sha256=r.ELF)))
        for action in ("dry","execute"):
            proc=subprocess.run([shutil.which("bash"),str(HERE/"run.sh"),"cfg.json","leaf.json",action],
                  env=env,cwd=path,capture_output=True,timeout=60)
            status=path/doc["run"]/"status.json"
            if proc.returncode:
                raise RuntimeError((action,proc.returncode,proc.stderr.decode()[-800:],read(status) if status.exists() else None))
            if action=="execute":
                assert read(status)["stage"]=="collected"
                pieces=[json.loads(line) for line in proc.stdout.splitlines()]
                assert len(pieces)>1 and [p["index"] for p in pieces]==list(range(len(pieces)))
                archive=base64.b64decode("".join(read(path/(p["namespace"]+"-ConfigMap-"+p["name"]))["data"]["part"] for p in pieces),validate=True)
                assert all(hashlib.sha256(archive).hexdigest()==p["sha256"] for p in pieces)
            print("offline CLI "+action+" OK")
if __name__=="__main__":
    if os.getenv("TRG_MOCK")=="1":fake()
    else:tests()
