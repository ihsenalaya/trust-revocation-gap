"""Verify the shell handoff to the actual plan.generate on four synthetic Pod documents."""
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
def read(p):return json.loads(Path(p).read_text())
def write(p,x):Path(p).write_text(json.dumps(x))
def output(x):print(json.dumps(x))
def uid(k):return str(uuid.uuid5(uuid.NAMESPACE_DNS,k))

def cli():
    args=sys.argv[1:]
    ns=""
    while args[0].startswith("-"):
        if args[0]=="-n":ns=args[1];args=args[2:]
        elif args[0].startswith("--request-timeout"):args=args[1:]
        else:raise RuntimeError(args)
    op,key,*rest=args
    cfg=read("settings.json")
    i=read("inventory.json")
    run=cfg["run"]
    pods=read("pods")
    if op=="get":
        if key=="namespace":
            if rest[0]=="kube-system":return print(i["cluster_uid"])
            tag=rest[0][6:]
            return output(dict(metadata=dict(uid=i[("namespace" if tag=="protected" else tag)+"_uid"],labels={"trg32.io/pilot":run,"kubernetes.io/metadata.name":rest[0]}),status=dict(phase="Active")))
        if key=="node":
            return output(dict(metadata=dict(uid=i["node_uids"][0],labels={"kubernetes.io/hostname":cfg["nodes"][0]}),
                status=dict(nodeInfo=dict(bootID=i["boots"][0]),conditions=[dict(type="Ready",status="True")])))
        if key=="validatingwebhookconfiguration":
            return output(dict(metadata=dict(uid=uid("guard"),resourceVersion="9",labels={"trg32.io/pilot":run}),
                webhooks=[dict(failurePolicy="Fail",name="guard.trg31.io",namespaceSelector=read("guard.json")["selector"],
                    clientConfig=dict(caBundle=cfg["webhook_ca"]))]))
        if key=="pod":
            obj=next(p for p in pods.values() if p["metadata"]["name"]==rest[0])
            return print(obj["metadata"]["uid"]) if "jsonpath={.metadata.uid}" in rest else output(obj)
        if key=="pods":
            return output(dict(items=[pods[rest[1].split("=")[1]]]))
        if key=="cm":
            if rest[0]=="trg31-probes":
                return output(dict(metadata=dict(uid=uid(ns),resourceVersion="7",labels={"trg32.io/pilot":run}),data={"plan.json":"{}"}))
            return output(dict(metadata=dict(uid=i["journal_uid"]),data=dict(state="TRUSTED",operational="applied",generation="6",
                assessmentUID=i["assessment_uid"],workloadUID=i["workload_uid"])))
        if key.startswith("artifacttrust"):return output(dict(metadata=dict(uid=i["assessment_uid"])))
        if key.startswith(("networkpolicies","ciliumnetworkpolicies")):return output(dict(kind="fixture"))
    if op=="exec":
        text=args[-1]
        if "env[\"generate\"]" in text:
            return subprocess.run([sys.executable,"-I","-B","-S","-c",
              text.replace("/opt/trg31/plan.py",str(HERE.parents[2]/"trg-3-1-ebpf-enforcement/lecture/verifier/plan.py"))],check=True)
        if "gzip.GzipFile" in text:
            return subprocess.run([sys.executable,"-I","-B","-S","-c",text],check=True)
        if text=="revoked":Path("revoked").touch()
        return
    if op=="patch":
        x=json.loads(rest[rest.index("-p")+1])
        write("patch-"+ns,x[-1]["value"])
        return output(dict(metadata=dict(uid=uid(ns),resourceVersion="8"),data={"plan.json":x[-1]["value"]}))
    if op=="rollout":return
    if op=="create":
        x=json.load(sys.stdin)
        x["metadata"]["uid"]=uid(x["metadata"]["name"])
        write(x["metadata"]["name"],x)
        return output(x)
    if op=="logs":
        role=next(n for n,v in pods.items() if v["metadata"]["name"]==key)
        sha=hashlib.sha256(read("patch-trg31-controls").encode()).hexdigest()
        output(dict(role=role,kind="open",seq=0,plan=sha,data=dict(boot=i["boots"][0])))
        if "--limit-bytes=2200" in rest:return
        for dst in (["target","witness"] if role=="client" else ["client"]):
            for mode in ("new","persistent"):
                for seq in range(5):
                    outcome="timeout" if role=="target" and seq==1 and os.getenv("FAIL") else "ok"
                    output(dict(kind="result",plan=sha,data=dict(outcome=outcome,message=dict(seq=seq,dst=dst,mode=mode))))
        return
    raise RuntimeError(args)

def tests():
    sys.path.insert(0,str(HERE.parent))
    from test_render import sample,select,r
    c,i,blocks=sample(placement="intra")
    i["boots"][0]=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for key in ("bash","jq","cat","tr","mktemp","tar","base64","cp","sha256sum"):
            (folder/key).symlink_to(shutil.which(key))
        (folder/"sleep").symlink_to("/bin/true")
        path=folder/"kubectl"
        path.write_text("#!/bin/sh\nexec "+sys.executable+" -I -B '"+str(Path(__file__).resolve())+"' \"$@\"\n")
        path.chmod(0o700)
        write(folder/"settings.json",c)
        write(folder/"inventory.json",i)
        write(folder/"status.json",dict(run=c["run"],exit=0,stage="activated"))
        write(folder/"guard.json",dict(uid=uid("guard"),rv="9",
            selector={"matchLabels":{"kubernetes.io/metadata.name":"trg31-protected"},"matchExpressions":[
                dict(key="kubernetes.azure.com/managedby",operator="NotIn",values=["aks"]),
                dict(key="control-plane",operator="NotIn",values=["true"])]}))
        write(folder/"agent-created.jsonl",dict(uid=uid("agent")))
        shutil.copyfile(r.BASE/"verifier/plan.py",folder/"plan.py")
        pods={}
        for n,role in enumerate(("client","target","witness","observer","webhook","controller","source","agent")):
            if role=="agent":p=select(blocks,"Pod",c["run"]+"-agent")
            else:
                d=select(blocks,"Deployment",role)
                p=d["spec"]["template"]
                p.update(kind="Pod",apiVersion="v1")
                rs=role+"-12345"
                p["metadata"].update(name=rs+"-abcde",namespace=d["metadata"]["namespace"],ownerReferences=[dict(
                    controller=True,kind="ReplicaSet",apiVersion="apps/v1",name=rs,uid=uid(rs))])
            p["metadata"].update(uid=uid(role),resourceVersion="100")
            ps=p["spec"]
            ps["nodeName"]=c["nodes"][0]
            ctr,=ps["containers"]
            cid="containerd://"+hashlib.sha256(role.encode()).hexdigest()
            p["status"]=dict(phase="Running",podIP=f"10.0.0.{n+1}",containerStatuses=[dict(name=ctr["name"],
                ready=True,state={"running":{}},restartCount=0,imageID=ctr["image"],containerID=cid)])
            pods[role]=p
            if role in ("target","source","webhook"):write(folder/(role+".json"),dict(name=p["metadata"]["name"],uid=uid(role),cid=cid))
        write(folder/"pods",pods)
        env=dict(PATH=tmp,TMPDIR=tmp,ISOLATED_CLI="1",KUBE_SYSTEM_UID=i["cluster_uid"])
        if "LD_LIBRARY_PATH" in os.environ:env["LD_LIBRARY_PATH"]=os.environ["LD_LIBRARY_PATH"]
        for case in ("failed","success"):
            e=dict(env,FAIL="1" if case=="failed" else "")
            p=subprocess.run([shutil.which("bash"),str(HERE/"drive.sh")],cwd=tmp,capture_output=True,env=e,timeout=50)
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(p.stdout)),mode="r:") as t:
                result=json.load(t.extractfile("./driver.json"))
                assert result["stage"]==("baseline" if case=="failed" else "issued"),(result,p.stderr[-500:])
                assert (p.returncode==0)==(case=="success"),(case,p.returncode)
                assert (folder/"revoked").exists()==(case=="success")
                if case=="success":
                    for member in t.getmembers():
                        if member.isfile():
                            name=member.name.removeprefix("./")
                            assert Path(name).name==name
                            (folder/name).write_bytes(t.extractfile(member).read())
            print("synthetic: "+case+" OK")
        p=subprocess.run([shutil.which("bash"),str(HERE/"capture.sh")],cwd=tmp,capture_output=True,env=env,timeout=50)
        assert p.returncode==0,(p.returncode,p.stderr[-400:])
        parts=[json.loads(x) for x in p.stdout.splitlines()]
        raw=base64.b64decode("".join(read(folder/part["name"])["data"]["part"] for part in parts),validate=True)
        assert hashlib.sha256(raw).hexdigest()==parts[0]["sha256"]
        print("private export test OK")
if __name__=="__main__":
    if os.getenv("ISOLATED_CLI"):cli()
    else:tests()
