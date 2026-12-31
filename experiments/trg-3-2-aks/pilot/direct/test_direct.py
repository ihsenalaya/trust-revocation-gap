"""Offline admission + preflight checks with a closed PATH. No Kubernetes transport."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid

HERE=Path(__file__).resolve().parent

def uid(x):return str(uuid.uuid5(uuid.NAMESPACE_DNS,x))
def read(p):return json.loads(Path(p).read_text())
def write(p,x):Path(p).write_text(json.dumps(x))
def output(x):print(json.dumps(x))

def cli():
    args=sys.argv[1:]
    if args[0].startswith("--request-timeout"):args=args[1:]
    if args[0]=="-n":args=args[2:]
    op,k,*rest=args
    c=read("settings.json")
    i=read("inventory.json")
    run=c["run"]
    node=c["nodes"][0]
    target=read("40-challenge.json")["items"][0]
    target["metadata"].update(uid=i["workload_uid"],resourceVersion="1")
    trial=Path("phase")
    active=trial.exists()
    fail=os.environ.get("STOP")
    if op in ("rollout","wait","exec"):return
    if op=="patch":
        assert active
        Path("patched").touch()
        return
    if op=="create":
        if k=="--dry-run=server" and not active:
            assert json.load(sys.stdin)["metadata"]["name"]=="trg32-unowned"
            if fail=="owner":return
            if fail=="wrong":
                print('admission webhook "guard.trg31.io" denied the request: TRG31 spec',file=sys.stderr)
                sys.exit(1)
            print('Error from server (Forbidden): admission webhook "guard.trg31.io" denied the request: TRG31 owner',file=sys.stderr)
            sys.exit(1)
        if k=="-f" and rest[0]=="30-guard.json":assert not os.getenv("RESUME_GUARD_UID")
        if k=="-f" and rest[0]=="50-control.json":trial.touch()
        elif k in ("--dry-run=server","-f") and "-" in rest:
            obj=json.load(sys.stdin)
            obj["metadata"].update(uid=uid(obj["metadata"]["name"]),resourceVersion="4")
            output(obj)
        return
    assert op=="get",args
    if k=="--raw=/apis/cilium.io/v2":
        return output({"resources":[] if fail=="cilium" else [dict(name="ciliumnetworkpolicies",namespaced=True)]})
    name=rest[0]
    if k=="namespace":
        if name=="kube-system":return print(i["cluster_uid"])
        tag=name[6:]
        ident=i[("namespace" if tag=="protected" else tag)+"_uid"]
        if "jsonpath={.metadata.uid}" in args:return print(ident)
        return output(dict(metadata=dict(uid=ident,labels={"trg32.io/pilot":run,"kubernetes.io/metadata.name":name,"control-plane":"true" if fail=="excluded" else "false"}),status=dict(phase="Active")))
    if k=="node":
        return output(dict(metadata=dict(uid=i["node_uids"][0],labels={"kubernetes.io/hostname":node}),
            status=dict(nodeInfo=dict(bootID=i["boots"][0]),conditions=[dict(type="Ready",status="True")])))
    if "--ignore-not-found" in rest:
        if k=="validatingwebhookconfiguration" and os.getenv("RESUME_GUARD_UID"):return print("trg31-guard")
        if k!="cm" or not active:return
    if k=="validatingwebhookconfiguration":
        g=read("30-guard.json")["items"][0]
        g["metadata"].update(uid=uid("guard"),resourceVersion="5")
        if os.getenv("RESUME_GUARD_UID"):
            w=g["webhooks"][0]
            w.update(objectSelector={})
            w["namespaceSelector"].update(matchExpressions=[
                dict(key="kubernetes.azure.com/managedby",operator="NotIn",values=["aks"]),
                dict(key="control-plane",operator="NotIn",values=["true"])])
            if fail=="extra":w["namespaceSelector"]["matchExpressions"].append(dict(key="x",operator="Exists"))
        return output(g)
    if k in ("cm","configmap"):
        rec=json.dumps(dict(State="TRUSTED",Generation=7,Binding=dict(AssessmentUID=i["assessment_uid"],
                WorkloadUID=i["workload_uid"],Image=c["images"]["probe"])))
        data=dict(record=rec,signature="a"*88) if active else {"bootstrap":"trg32/v1"}
        if name=="trg31-decision":
            data=dict(state="TRUSTED",backend="C",image=c["images"]["probe"],operational="applied",generation="7")
        return output(dict(metadata=dict(uid=i["journal_uid"]),data=data))
    if k=="deployment":
        if name=="target":
            if Path("patched").exists():target["spec"]["replicas"]=1
            return output(target)
        return output(dict(metadata=dict(uid=uid(name+"-dep"),labels={"trg32.io/pilot":run}),spec=dict(replicas=1)))
    if k=="replicaset":
        role=name.split("-")[0]
        return output(dict(metadata=dict(uid=uid(name),ownerReferences=[dict(controller=True,
             uid=i["workload_uid"] if role=="target" else uid(role+"-dep"),name=role,kind="Deployment")])))
    if k=="pod":return print(uid("source"))
    if k.startswith("artifacttrust"):
        return output(dict(metadata=dict(uid=i["assessment_uid"],generation=1),
            status=dict(trustState="TRUSTED",observedGeneration=1,conditions=[dict(type="TRG31Applied",status="True")])))
    if k=="pods" and not active and name=="-o":return output(dict(items=[]))
    role=rest[1].split("=")[-1] if name=="-l" else "target"
    if k.startswith("endpointslices"):
        flag=Path("slice-"+role)
        if not flag.exists():
            flag.touch()
            return output(dict(items=[]))
        port=8080 if role=="source" else 8443
        if fail=="port":port=443
        return output(dict(items=[dict(metadata=dict(uid=uid("slice-"+role)),ports=[dict(port=port,protocol="TCP")],
          endpoints=[dict(conditions=dict(ready=True),targetRef=dict(uid=uid(role)))])]))
    if k=="pods":
        p=target["spec"]["template"]
        rs=role+"-abc"
        p["metadata"].update(uid=uid(role),name=rs+"-abcde",ownerReferences=[dict(controller=True,kind="ReplicaSet",uid=uid(rs),name=rs)])
        p["spec"].update(nodeName=node)
        img=c["images"]["probe" if role=="target" else role]
        p["spec"]["containers"][0]["image"]=img
        state=dict(terminated=dict(exitCode=0)) if name=="-l" else dict(running={})
        p["status"]=dict(qosClass="BestEffort",containerStatuses=[dict(containerID="containerd://"+"b"*64,
            ready=True,restartCount=0,imageID=img)],initContainerStatuses=[dict(name="trg31-gate",restartCount=0,
            imageID=c["images"]["gate"],containerID="containerd://"+"a"*64,state=state)])
        return output(dict(items=[p]))
    raise RuntimeError(args)

def tests():
    sys.path.insert(0,str(HERE.parent))
    from test_render import sample
    c,i,docs=sample(placement="intra")
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for key in ("bash","jq","cat","tr","mktemp","tar","base64"):
            (folder/key).symlink_to(shutil.which(key))
        (folder/"sleep").symlink_to("/bin/true")
        path=folder/"kubectl"
        path.write_text("#!/bin/sh\nexec "+sys.executable+" -I -B '"+str(Path(__file__).resolve())+"' \"$@\"\n")
        path.chmod(0o700)
        shutil.copyfile(HERE.parent/"attach.sh",folder/"attach.sh")
        write(folder/"settings.json",c)
        write(folder/"inventory.json",i)
        for name in ("40-challenge","30-guard","50-control","agent-template","60-witness"):
            write(folder/(name+".json"),docs[name])
        for case in ("success","extra","baduid","excluded","owner","port","wrong","cilium","fresh"):
            trial=folder/"phase"
            if trial.exists():trial.unlink()
            patched=folder/"patched"
            if patched.exists():patched.unlink()
            e=dict(PATH=tmp,TMPDIR=tmp,ISOLATED_CLI="1",STOP=case,KUBE_SYSTEM_UID=i["cluster_uid"])
            if case in ("success","extra","baduid","excluded"):e["RESUME_GUARD_UID"]=uid("bad" if case=="baduid" else "guard")
            if "LD_LIBRARY_PATH" in os.environ:e["LD_LIBRARY_PATH"]=os.environ["LD_LIBRARY_PATH"]
            p=subprocess.run([shutil.which("bash"),str(HERE/"start.sh")],cwd=tmp,capture_output=True,env=e,timeout=60)
            assert p.stdout,(case,p.returncode,p.stderr[-600:])
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(p.stdout)),mode="r:") as t:
                result=json.load(t.extractfile("./status.json"))
                assert result["stage"]=={"owner":"guard","wrong":"guard","port":"source","cilium":"scope","success":"activated","fresh":"activated","baduid":"guard","extra":"guard","excluded":"guard"}[case],(result,p.stderr[-300:])
                assert (p.returncode==0)==(case in ("success","fresh")),(case,p.returncode)
                assert (folder/"patched").exists()==(case in ("success","fresh"))
            print("synthetic: "+case+" OK")
if __name__=="__main__":
    if os.getenv("ISOLATED_CLI"):cli()
    else:tests()
