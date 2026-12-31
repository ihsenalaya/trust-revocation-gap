"""Fictional resources and offline transport only. No cluster or real host mounts."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from test_withdraw import uid,read,write,output,cli as fallback
import empty_check as inspector


def report():
    view={"gates":{"secure":True,"count":0,"ro":True,"fs":"tmpfs"},
          "pins":{"secure":True,"count":1,"trg32":{"secure":True,"count":0},"ro":True,"fs":"bpf"},
          "state":{"secure":True,"count":0,"ro":True,"fs":"ext4"}}
    return dict(version="trg32-readonly-v1",empty_verified=True,boot_verified=True,first=view,second=view)


def cli():
    args=sys.argv[1:]
    if args[0].startswith("--request-timeout"):args=args[1:]
    namespace=None
    if args[0]=="-n":namespace=args[1];args=args[2:]
    op,k,*rest=args
    cfg=read("settings.json")
    i=read("inventory.json")
    if op=="get" and k=="node":
        return output({"metadata":{"uid":i["node_uids"][0],"labels":{"kubernetes.io/hostname":i["nodes"][0]}},
                       "status":{"nodeInfo":{"bootID":i["boots"][0]}}})
    if op=="get" and k=="pods" and "json" in args:return output({"items":[]})
    if op=="create":
        assert namespace=="trg31-system"
        doc=json.load(sys.stdin)
        c=doc["spec"]["containers"][0]
        assert all(m["readOnly"] for m in c["volumeMounts"])
        assert all(m["hostPath"]["type"]=="Directory" for m in doc["spec"]["volumes"])
        assert not doc["spec"]["automountServiceAccountToken"]
        assert c["securityContext"]["capabilities"]=={"drop":["ALL"]}
        doc["metadata"].update(uid=uid("audit"),resourceVersion="99")
        doc["spec"]["nodeName"]=cfg["nodes"][0]
        doc["status"]={"phase":"Succeeded","containerStatuses":[{"imageID":c["image"],"restartCount":0}]}
        write("db",read("db")+[doc])
        return output(doc)
    if op=="get" and k=="pod" and rest[0]==cfg["run"]+"-audit":
        if "jsonpath={.metadata.uid}" in args:return print(uid("audit"))
        for d in read("db"):
            if d["metadata"]["name"]==rest[0]:return output(d)
        assert "--ignore-not-found" in rest
        return
    if op=="logs":return output(report())
    return fallback()


def tests():
    sys.path.insert(0,str(HERE.parent))
    from test_render import sample
    c,i,blocks=sample(placement="intra")
    a=report()["first"]
    assert inspector.acceptable(a)
    for kind in ("pins","gates"):
        for bad in ({"count":2},{"secure":False}):
            x=report()["first"]
            x[kind].update(bad)
            assert not inspector.acceptable(x)
    a["pins"]["trg32"]["count"]=1
    assert not inspector.acceptable(a)
    a["pins"].pop("trg32")
    assert not inspector.acceptable(a)
    a["pins"]["count"]=0
    assert inspector.acceptable(a)
    a["pins"]["fs"]="overlay"
    assert not inspector.acceptable(a)
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for key in ("bash","jq","sha256sum","cat","tr","base64"):
            (folder/key).symlink_to(shutil.which(key))
        (folder/"sleep").symlink_to("/bin/true")
        path=folder/"kubectl"
        path.write_text("#!/bin/sh\nexec "+sys.executable+" -I -B '"+str(Path(__file__).resolve())+"' \"$@\"\n")
        path.chmod(0o700)
        write(folder/"settings.json",c)
        write(folder/"inventory.json",i)
        db=[]
        keys={"Namespace":{"trg31-protected":"namespace_uid","trg31-system":"system_uid","trg31-controls":"controls_uid"},
              "ConfigMap":{c["run"]:"journal_uid"},"Deployment":{"target":"workload_uid"}}
        for b in ("00-scope","10-access","15-journal","16-maintenance","20-services","30-guard","40-challenge","50-control"):
            for o in blocks[b]["items"]:
                m=o["metadata"]
                ident=i.get(keys.get(o["kind"],{}).get(m["name"]),uid(o["kind"]+m.get("namespace","")+m["name"]))
                m.update(uid=ident,resourceVersion="100")
                if o["kind"]=="Deployment" and m["name"]!="webhook":o["spec"]["replicas"]=0
                db.append(o)
        write(folder/"db",db)
        env=dict(PATH=tmp,TMPDIR=tmp,ISOLATED_CLI="1",KUBE_SYSTEM_UID=i["cluster_uid"],REGISTRY="sample.azurecr.io")
        if "LD_LIBRARY_PATH" in os.environ:env["LD_LIBRARY_PATH"]=os.environ["LD_LIBRARY_PATH"]
        def call(file,*args,ok=True):
            p=subprocess.run([shutil.which("bash"),str(HERE/file),*args],cwd=tmp,capture_output=True,env=env,timeout=60)
            assert (p.returncode==0)==ok,(p.returncode,p.stderr[-800:])
            return p.stdout
        write(folder/"failure.json",dict(run=c["run"],stage="captured",purpose="partial-failure-only"))
        for ns in ("trg31-protected","trg31-controls","trg31-system"):
            rows=[dict(kind=x["kind"],name=x["metadata"]["name"],uid=x["metadata"]["uid"],labels=x["metadata"]["labels"],
                       rules=x.get("rules"),subjects=x.get("subjects"),roleRef=x.get("roleRef"))
                  for x in db if x["metadata"].get("namespace")==ns]
            if ns=="trg31-system":
                for role in ("agent","retire"):
                    rows.append(dict(kind="Pod",name=c["run"]+"-"+role,uid=uid(role),labels={"trg32.io/pilot":c["run"]},
                                     node=c["nodes"][0],phase="Failed",app=[{"image":c["images"]["agent"]}],
                                     statuses=[{"state":{"terminated":{"exitCode":1}},"restartCount":0}]))
            write(folder/(ns+".json"),rows)
        for x in db:
            if x["kind"] in ("ClusterRoleBinding","ClusterRole","ValidatingWebhookConfiguration"):
                suffix="admissionregistration.k8s.io" if x["kind"].startswith("Validating") else "rbac.authorization.k8s.io"
                write(folder/(x["kind"].lower()+"s."+suffix+".json"),x)
        (folder/"agent-created.jsonl").write_text("".join(json.dumps(dict(name=c["run"]+"-"+k,uid=uid(k),target_uid=uid("pod")))+"\n" for k in ("agent","retire")))
        hs=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        (folder/"SHA256SUMS").write_text("".join(hs(p)+"  ./"+p.name+"\n" for p in folder.glob("*.json*")))
        digest=hs(folder/"SHA256SUMS")
        env.update(COPY_A_SHA256=digest,COPY_B_SHA256=digest)
        shutil.copy(HERE/"empty_check.py",folder)
        out=call("empty-check.sh")
        assert json.loads(out)["probe"]==report()
        print("Read-only pod, closed world, dual checks and synthetic empty-directory verifier OK")
        if (HERE/"empty-access.sh").is_file():
            (folder/"empty.json").write_bytes(out)
            env["EMPTY_A_SHA256"]=hs(folder/"empty.json")
            env["EMPTY_B_SHA256"]="0"*64
            call("empty-access.sh",ok=False)
            env["EMPTY_B_SHA256"]=env["EMPTY_A_SHA256"]
            call("empty-access.sh")
            assert all(x["kind"] not in ("RoleBinding","Role","ClusterRole","ClusterRoleBinding","ValidatingWebhookConfiguration","Pod") for x in read(folder/"db"))
            print("Withdrawal with separate empty receipt OK")


if __name__=="__main__":
    if os.getenv("ISOLATED_CLI"):cli()
    else:tests()

