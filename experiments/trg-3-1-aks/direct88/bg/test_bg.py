"""Only offline fixtures. Never create a socket or invoke a Kubernetes API."""
import copy
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare as p
import audit_probe as audit

ARGS=SimpleNamespace(registry="trg31example.azurecr.io",nodes=["aks-test-a","aks-test-b"],run="fixture-a")


def servers():
    objects=[]
    for i,role in enumerate(("sink","cross")):
        v=p.pod(ARGS,role)
        v["spec"]["nodeName"]=ARGS.nodes[i]
        v["metadata"]["uid"]="fixture-"+role
        v["status"]=dict(phase="Running",podIP="10.0.0."+str(i+1),containerStatuses=[dict(ready=True,
          restartCount=0,imageID="fixture",containerID="id"+role)])
        objects.append(v)
    return objects


def fixture():
    d={k:[] for k in audit.ROLES}
    def add(key,event,**values):
        d[key].append(dict(run=ARGS.run,role=key,mono=(len(d[key])+1)*10**9,event=event,**values))
    for k in ("sink","cross"):
        add(k,"listening")
    for k in ("blue","green","witness"):
        add(k,"begin",binding="d"*64)
        for cycle in (1,2,3):
            for dest,port in (("sink",8080),("sink",8081),("cross",8080),("metadata",80)):
                if k=="witness" and dest=="metadata":
                    continue
                ok=k=="witness" or dest=="sink" and port==8080
                t=len(d[k])*10**9
                add(k,"sample",dest=dest,port=port,allow=ok,cycle=cycle,seq=len(d[k]),observed="echo" if ok else "timeout",
                    start=t,end=t+750000000,verdict="PASS")
                if ok:
                    add(dest,"reply",port=port)
        add(k,"end",n=len(d[k])-1,violations=0,unknown=0)
    d["policies"]=[v for v in p.fence(ARGS) if v["kind"]=="NetworkPolicy"]
    for i,v in enumerate(d["policies"]):
        v["metadata"].update(uid="n"+str(i),resourceVersion="A")
    return d


class Isolation(unittest.TestCase):
    def test_servers(self):
        p.scope(ARGS)
        ids=p.bind(ARGS,servers())
        self.assertRegex(ids["binding"],"^[a-f0-9]{64}$")
        for role in ("blue","green","witness"):
            spec=p.pod(ARGS,role,ids)["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertFalse(spec["enableServiceLinks"])
            self.assertFalse(spec.get("volumes"))
            self.assertEqual(len(spec["containers"]),1)
            self.assertTrue(spec["containers"][0]["image"].endswith(p.PIN))
            compile(spec["containers"][0]["command"][-1],"wire.py","exec")

    def test_veto_identity(self):
        for key,val in (("automountServiceAccountToken",True),("serviceAccountName","default"),
                           ("hostNetwork",True),("volumes",[{}]),("initContainers",[{}]),("nodeName","other")):
            pair=servers()
            pair[0]["spec"][key]=val
            with self.assertRaises(ValueError):
                p.bind(ARGS,pair)
        pair=servers()
        pair[1]["metadata"]["uid"]=pair[0]["metadata"]["uid"]
        with self.assertRaises(ValueError):
            p.bind(ARGS,pair)
        pair=servers()
        pair[0]["status"]["podIP"]="169.254.169.254"
        with self.assertRaises(ValueError):
            p.bind(ARGS,pair)

    def test_complete(self):
        result=audit.verify(ARGS.run,fixture())
        self.assertEqual(result["control"],"PASS")
        self.assertEqual(result["counts"],dict(echo=15,timeout_sink=6,timeout_cross=6,timeout_metadata=6))
        self.assertFalse(result["historical_approved"])

    def test_missing(self):
        for key in audit.ROLES:
            d=fixture()
            d.pop(key)
            self.assertEqual(audit.verify(ARGS.run,d)["control"],"INCONCLUSIVE")

    def test_forbidden_outweighs_missing(self):
        d=fixture()
        d["blue"][4]["observed"]="connected"
        d.pop("witness")
        self.assertEqual(audit.verify(ARGS.run,d)["control"],"FAIL")

    def test_reject_ambiguities(self):
        for action in (lambda d:d["blue"].pop(2), lambda d:d["green"].append(d["green"][1]),
                 lambda d:d["blue"][0].update(binding="e"*64),lambda d:d["green"][4].update(observed="errno-111"),
                 lambda d:d["policies"][1]["spec"].update(ingress=[{}]),lambda d:d["policies"].pop(),
                 lambda d:d["sink"].pop(),lambda d:d["blue"][4].update(start=0,end=2)):
            d=fixture()
            action(d)
            self.assertEqual(audit.verify(ARGS.run,d)["control"],"INCONCLUSIVE")
        with self.assertRaises(ValueError):
            audit.rows('{"a":1,"a":2}')

    def test_strict_snapshot(self):
        import recheck
        d=fixture()
        pair=servers()
        for v in pair:
            st=v["status"]["containerStatuses"][0]
            v["metadata"]["resourceVersion"]="fixture"
            st.update(containerID="containerd://"+st["containerID"],name="probe",imageID=ARGS.registry+p.PIN)
        links=p.bind(ARGS,pair)
        for i,k in enumerate(("blue","green","witness")):
            v=p.pod(ARGS,k,links)
            d[k][0]["binding"]=links["binding"]
            v["spec"]["nodeName"]=v["spec"]["nodeSelector"]["kubernetes.io/hostname"]
            v["metadata"].update(uid=k,resourceVersion="a")
            v["status"]=dict(phase="Succeeded",podIP="10.0.0."+str(i+3),containerStatuses=[dict(name="probe",
                restartCount=0,imageID=ARGS.registry+p.PIN,containerID="containerd://"+k,state=dict(terminated=dict(exitCode=0)))])
            pair.append(v)
        d["accounts"]=[r for r in p.fence(ARGS) if r["kind"]=="ServiceAccount"]
        for v in d["accounts"]:
            v["metadata"]["uid"]="sa-"+v["metadata"]["namespace"]
        d["pods"]=pair
        self.assertEqual(recheck.verify(ARGS,d)["control"],"PASS")
        for edit in (lambda x:x["pods"][0]["metadata"].update(uid="new"), lambda x:x["accounts"].pop(),
                     lambda x:x["pods"][-1]["status"]["containerStatuses"][0].update(imageID="wrong"),
                     lambda x:x["pods"][-1]["spec"].update(hostPID=True),lambda x:x.pop("policies")):
            altered=copy.deepcopy(d)
            edit(altered)
            self.assertEqual(recheck.verify(ARGS,altered)["control"],"INCONCLUSIVE")


if __name__=="__main__":
    unittest.main()
