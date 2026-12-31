"""Local-only render tests. No cluster, cloud access or persistent keys."""
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))
import render as r

NODES=["aks-nodea","aks-nodeb"]
ROLES=("control","probe","agent")
IMAGES={k:"test.azurecr.io/trg/test@sha256:"+str(i)*64 for i,k in enumerate(ROLES)}


def sample(mode="C",action="quarantine",placement="inter"):
    cfg,secrets=r.settings(f"trg32-pilot-{mode.lower()}-01",NODES,mode,action,
                          {k:v for k,v in IMAGES.items() if k!="agent" or mode=="C"},placement)
    uid=lambda:str(uuid.uuid4())
    inv={k+"_uid":uid() for k in ("cluster","system","namespace","controls","journal","workload","assessment")}
    inv.update(node_uids=[uid(),uid()],boots=[uid(),uid()],nodes=cfg["nodes"],run=cfg["run"])
    return cfg,inv,{**r.opening(cfg,secrets),**r.application(cfg,inv)}


def select(all_objects,kind,name):
    x,=[x for batch in all_objects.values() for x in batch["items"] if x["kind"]==kind and x["metadata"]["name"]==name]
    return x


class Render(unittest.TestCase):
    def test_bad_scope(self):
        for nodes,imgs in ((NODES[:1],IMAGES),([NODES[0]]*2,IMAGES),
                          (["aks-nodea","other"],IMAGES),(NODES,dict(IMAGES,agent=IMAGES["probe"])),
                          (NODES,dict(IMAGES,control="test.azurecr.io/trg/test:latest"))):
            with self.assertRaises(ValueError):
                r.settings("trg32-pilot-c-01",nodes,"C","quarantine",imgs)

    def test_binding(self):
        c,i,_=sample()
        for attr,bad in (("journal_uid",i["assessment_uid"]),("namespace_uid","bad"),("run","trg32-pilot-b-01"),
                         ("nodes",NODES[::-1]),("boots",i["node_uids"])):
            with self.assertRaises(ValueError):
                r.application(c,{**i,attr:bad})

    def test_keys_and_setup(self):
        c,i,w=sample()
        self.assertNotIn("seed",json.dumps(c))
        self.assertNotIn("PRIVATE KEY",json.dumps(c))
        keys=[]
        for role,field in (("signer","signer_public"),("decision","decision_public"),("agent","agent_public")):
            data=select(w,"Secret","trg31-"+role)["data"]
            raw=base64.b64decode(next(iter(data.values())),validate=True)
            sk=r.ed25519.Ed25519PrivateKey.from_private_bytes(raw)
            self.assertEqual(base64.b64decode(c[field]),sk.public_key().public_bytes(r.ser.Encoding.Raw,r.ser.PublicFormat.Raw))
            keys.append(c[field])
        self.assertEqual(len(set(keys)),3)
        self.assertEqual(select(w,"ConfigMap",c["run"])["data"],{"bootstrap":"trg32/v1"})
        wh,=select(w,"ValidatingWebhookConfiguration","trg31-guard")["webhooks"]
        self.assertEqual(wh["clientConfig"]["caBundle"],c["webhook_ca"])
        self.assertEqual(wh["namespaceSelector"],{"matchLabels":{"kubernetes.io/metadata.name":"trg31-protected"}})
        self.assertEqual(wh["failurePolicy"],"Fail")
        self.assertEqual(wh["rules"][0]["resources"],["pods","pods/ephemeralcontainers"])
        for name in ("source","webhook","controller"):
            svc=select(w,"Deployment",name)["spec"]["template"]["spec"]
            ctr=svc["containers"][0]
            vals={e["name"]:e.get("value") for e in ctr["env"]}
            self.assertEqual(len(vals),len(ctr["env"]))
            self.assertEqual(vals["TRG32_JOURNAL_UID"],i["journal_uid"])
            self.assertEqual(vals["TRG32_NAMESPACE_UID"],i["namespace_uid"])
            self.assertEqual(vals["TRG32_PUBLIC_KEY_B64"],c["decision_public"])
            if name=="controller":
                self.assertEqual(ctr["command"],["/operator32"])
            if name=="webhook":
                self.assertEqual(vals["TRG32_HOST_A"],NODES[0])
                self.assertEqual(vals["TRG32_HOST_B"],NODES[1])
            if name=="source":
                self.assertEqual(vals["TRG32_ASSESSMENT_UID"],i["assessment_uid"])
                self.assertEqual(vals["TRG32_WORKLOAD_UID"],i["workload_uid"])

    def test_scoped_rights(self):
        for mode in ("B","C"):
            for action in ("quarantine","evict"):
                c,_,w=sample(mode,action)
                for k,v in w.items():
                    for x in v["items"]:
                        self.assertEqual(x["metadata"]["labels"][r.OWNER],c["run"])
                        self.assertNotEqual(x["kind"],"DaemonSet")
                ctl=select(w,"Role","controller")["rules"]
                self.assertEqual(any("pods/eviction" in rule["resources"] for rule in ctl),action=="evict")
                self.assertNotIn("*",json.dumps(ctl))
                for who in ("controller","webhook")+(("agent",) if mode=="C" else ()):
                    rule,=select(w,"Role","trg32-journal-"+who)["rules"]
                    self.assertEqual(rule["verbs"],["get","update"] if who=="controller" else ["get"])
                    self.assertEqual(rule["resourceNames"],[c["run"]])
                if mode=="B":
                    self.assertNotIn("16-maintenance",w)
                    self.assertNotIn("agent-template",w)
                    self.assertNotIn("hostPath",json.dumps(w))
                else:
                    rule,=select(w,"ClusterRole",c["run"])["rules"]
                    self.assertEqual(rule,{"apiGroups":[""],"resources":["namespaces"],"resourceNames":[r.PRO],"verbs":["get"]})

    def test_scoped_agent(self):
        c,i,w=sample()
        dep=select(w,"Deployment","target")["spec"]
        self.assertEqual(dep["replicas"],0)
        t=dep["template"]["spec"]
        self.assertEqual(t["volumes"][1]["hostPath"],{"path":"/run/"+c["run"],"type":"DirectoryOrCreate"})
        self.assertNotIn("command",t["initContainers"][0])
        self.assertNotIn("args",t["initContainers"][0])
        for role in ("agent","retire"):
            s=select(w,"Pod",c["run"]+"-"+role)["spec"]
            self.assertFalse(any(s.get(k) for k in ("hostNetwork","hostPID","hostIPC")))
            self.assertEqual(s["nodeSelector"][r.HOST],NODES[0])
            self.assertNotIn("nodeName",s)
            ctr,=s["containers"]
            caps=ctr["securityContext"]["capabilities"]
            self.assertEqual(set(caps["add"]),{"NET_ADMIN","BPF"})
            self.assertEqual(caps["drop"],["ALL"])
            self.assertTrue(next(x["readOnly"] for x in ctr["volumeMounts"] if x["name"]=="cg"))
            paths={x["name"]:x["hostPath"]["path"] for x in s["volumes"] if "hostPath" in x}
            self.assertEqual(paths["cg"],"UNBOUND")
            self.assertEqual(paths["pins"],"/sys/fs/bpf/"+c["run"])
            if role=="agent":
                self.assertEqual(paths["proofs"],"/var/lib/trg32/"+i["namespace_uid"])
                self.assertIn("trg31-agent",json.dumps(s))
            else:
                self.assertNotIn("trg31-agent",json.dumps(s))
                self.assertNotIn("proofs",paths)

    def test_probe_plan(self):
        src=r.BASE/"verifier"
        sys.path.insert(0,str(src))
        spec=importlib.util.spec_from_file_location("parent_plan",src/"plan.py")
        plan=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(plan)
        sys.path.remove(str(src))
        for mode in ("B","C"):
            for placement in ("inter","intra"):
                c,i,w=sample(mode,placement=placement)
                pods={}
                for n,role in enumerate(("target","client","witness","observer")):
                    dep=select(w,"Deployment",role)
                    p=copy.deepcopy(dep["spec"]["template"])
                    rs=role+"-12345"
                    p.update(apiVersion="v1",kind="Pod")
                    p["metadata"].update(name=rs+"-abcde",uid=str(uuid.uuid4()),resourceVersion="100",
                        namespace=dep["metadata"]["namespace"],ownerReferences=[dict(controller=True,kind="ReplicaSet",apiVersion="apps/v1",name=rs,uid=str(uuid.uuid4()))])
                    ps=p["spec"]
                    ps["nodeName"]=ps["nodeSelector"][r.HOST]
                    self.assertEqual(ps["nodeName"],NODES[int(role in ("observer","client") and placement=="inter")])
                    ctr,=ps["containers"]
                    p["status"]=dict(phase="Running",podIP=f"10.0.0.{n+1}",containerStatuses=[dict(name=ctr["name"],
                        ready=True,state={"running":{}},restartCount=0,imageID=ctr["image"],containerID="containerd://"+hashlib.sha256(role.encode()).hexdigest())])
                    pods[role]=p
                spec=dict(run=c["run"],start_ns=11000000000,duration_s=60,generation=1,assessment_uid=i["assessment_uid"],
                          workload_uid=i["workload_uid"],image=c["images"]["probe"],backend=mode)
                p,m=plan.generate(spec,pods,0)
                self.assertEqual(set(m),{r.PRO,r.SYS,r.CTRL})
                self.assertEqual(p["run"],c["run"])

if __name__=="__main__":
    unittest.main()
