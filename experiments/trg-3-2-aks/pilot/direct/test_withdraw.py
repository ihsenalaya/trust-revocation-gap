"""Test deletion guards on local JSON fixtures only. Does not resolve real kubectl."""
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
    if args[0].startswith("--request-timeout"):args=args[1:]
    ns=""
    if args[0]=="-n":ns=args[1];args=args[2:]
    op,key,*rest=args
    cfg=read("settings.json")
    inv=read("inventory.json")
    docs=read("db")
    def objs(ns,kind,name=""):
        return [o for o in docs if o["metadata"].get("namespace","")==ns and o["kind"]==kind and
                (not name or o["metadata"]["name"]==name)]
    if op=="delete":
        assert key.startswith("--raw=")
        path=key.split("=",1)[-1].split("/")
        name=path[-1]
        kind=path[-2]
        n=path[-3] if path[-4]=="namespaces" else ""
        ob,=[o for o in docs if o["kind"].lower()+"s"==kind and o["metadata"]["name"]==name and o["metadata"].get("namespace","")==n]
        req=json.load(sys.stdin)["preconditions"]
        assert req["uid"]==ob["metadata"]["uid"] and req["resourceVersion"]==ob["metadata"]["resourceVersion"]
        docs.remove(ob)
        write("db",docs)
        return
    if op=="patch":
        assert key=="deployment"
        name=rest[0]
        ob,=objs(ns,"Deployment",name)
        tests=json.loads(rest[rest.index("-p")+1])
        assert tests[0]["value"]==ob["metadata"]["uid"] and tests[1]["value"]==ob["metadata"]["resourceVersion"]
        assert tests[2]["value"]==ob["spec"]["replicas"]==1 and tests[3]["value"]==0
        ob["spec"]["replicas"]=0
        write("db",docs)
        return
    assert op=="get",args
    if key=="namespace":
        if rest[0]=="kube-system":return print(inv["cluster_uid"])
        return output(objs("","Namespace",rest[0])[0])
    if key=="node":return output(dict(metadata=dict(uid=inv["node_uids"][0]),status=dict(nodeInfo=dict(bootID=inv["boots"][0]))))
    if "," in key:
        return output(dict(items=[o for o in docs if o["metadata"].get("namespace","")==ns and o["kind"].lower()+"s" in key.split(",")]))
    if key=="events":return output(dict(items=[]))
    if key in ("pods","pod"):return
    if key=="cm":key="configmaps"
    name=rest[0]
    found=[o for o in docs if o["kind"].lower()+"s"==key.split(".")[0].removesuffix("s")+"s" and
           o["metadata"].get("namespace","")==ns and o["metadata"]["name"]==name]
    if not found:
        assert "--ignore-not-found" in rest, args
        return
    assert len(found)==1
    output(found[0])

def tests():
    sys.path.insert(0,str(HERE.parent))
    from test_render import sample
    c,i,blocks=sample(placement="intra")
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
        db=[]
        keys={"Namespace":{"trg31-protected":"namespace_uid","trg31-system":"system_uid","trg31-controls":"controls_uid"},
              "ConfigMap":{c["run"]:"journal_uid"},"Deployment":{"target":"workload_uid"},
              "ArtifactTrustAssessment":{"assessment":"assessment_uid"}}
        for b in ("00-scope","10-access","15-journal","16-maintenance","20-services","30-guard","40-challenge","50-control"):
            for o in blocks[b]["items"]:
                m=o["metadata"]
                ident=i.get(keys.get(o["kind"],{}).get(m["name"]),uid(o["kind"]+m.get("namespace","")+m["name"]))
                m.update(uid=ident,resourceVersion="100")
                if o["kind"]=="Deployment" and m["name"]=="target":o["spec"]["replicas"]=1
                db.append(o)
        write(folder/"db",db)
        env=dict(PATH=tmp,TMPDIR=tmp,ISOLATED_CLI="1",KUBE_SYSTEM_UID=i["cluster_uid"])
        if "LD_LIBRARY_PATH" in os.environ:env["LD_LIBRARY_PATH"]=os.environ["LD_LIBRARY_PATH"]
        def call(file,*args,ok=True):
            p=subprocess.run([shutil.which("bash"),str(HERE/file),*args],cwd=tmp,capture_output=True,env=env,timeout=90)
            assert (p.returncode==0)==ok,(p.returncode,p.stderr[-800:])
            return p.stdout
        out=call("failure.sh")
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(out)),mode="r:") as t:
            for item in t:
                if not item.isfile():continue
                nm=item.name.removeprefix("./")
                assert nm==Path(nm).name
                (folder/nm).write_bytes(t.extractfile(item).read())
        digest=hashlib.sha256((folder/"SHA256SUMS").read_bytes()).hexdigest()
        env.update(COPY_A_SHA256=digest,COPY_B_SHA256="f"*64)
        call("withdraw.sh","quiesce",ok=False)
        env.update(COPY_B_SHA256=digest)
        call("withdraw.sh","quiesce")
        call("withdraw.sh","access")
        end=read(folder/"db")
        assert all(o["kind"] not in ("RoleBinding","Role","ClusterRole","ClusterRoleBinding","ValidatingWebhookConfiguration") for o in end)
        assert len([o for o in end if o["kind"]=="Namespace"])==3
        assert all(o["spec"]["replicas"]==0 for o in end if o["kind"]=="Deployment")
        print("offline inventory, missing copy, quiescence, access withdrawal OK")

if __name__=="__main__":
    if os.getenv("ISOLATED_CLI"):cli()
    else:tests()
