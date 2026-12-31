"""Offline checks only. The tiny records below are never measurements."""
import hashlib,io,sys,subprocess,tarfile,unittest,copy,json,tempfile,shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import arm,comparison,authorize,cost,pair,pod,read_live as L
from plan import pack

NODES=("aks-node0","aks-node1")
HOST="example.azurecr.io"

def case(id="nv32h-01-1",nodes=NODES,img=L.IMAGE):
    return arm.project(id,list(nodes),HOST,img,"qualification","test-local")

class Live(unittest.TestCase):
    def test_positions(self):
        for slot in L.H.positions():
            doc=case(slot["id"])
            self.assertEqual(doc["position"],slot)
            self.assertEqual(doc["node"],NODES[slot["target_node"]])
            for kind in ("client","witness"):
                self.assertEqual(doc[kind]["metadata"]["namespace"],"trg31-hc-u")
                self.assertEqual(doc[kind]["spec"]["nodeSelector"]["kubernetes.io/hostname"],NODES[slot[kind+"_node"]])
            for obj in doc["setup"]:
                if obj["kind"]=="Role":
                    for rule in obj["rules"]:
                        self.assertNotIn("networking.k8s.io",rule["apiGroups"])
                        self.assertNotIn("delete",rule["verbs"])
                if obj["kind"]=="Deployment":
                    spec=obj["spec"]["template"]["spec"]
                    self.assertFalse(spec["automountServiceAccountToken"])
                    self.assertEqual(spec["containers"][0]["image"],doc["leaf"])
                    self.assertEqual(spec.get("initContainers") is not None,slot["arm"]=="TRG32")
                    ctx=spec["containers"][0]["securityContext"]
                    self.assertEqual(ctx["runAsNonRoot"],slot["arm"]=="NeuVector")
                    self.assertFalse(ctx["privileged"])

    def test_foreign(self):
        for kwargs in ({"id":"nv32h-09-1"},{"nodes":["aks-x","aks-x"]},{"img":arm.UNHELD},{"img":"blue:latest"}):
            self.assertRaises(ValueError,case,**kwargs)

    def test_ro(self):
        doc=case()
        for i in ("cost0","cost1"):
            spec=doc[i]["spec"]
            self.assertEqual(spec["volumes"],[dict(name="cg",hostPath=dict(path="/sys/fs/cgroup",type="Directory"))])
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertEqual(spec["containers"][0]["volumeMounts"],[dict(name="cg",mountPath="/host-cgroup",readOnly=True)])
            self.assertEqual(spec["containers"][0]["securityContext"]["capabilities"],{"drop":["ALL"]})
        self.assertRaises(ValueError,cost.group,dict(uid="../",cid="0"*64))

    def test_open_loop(self):
        plan=L.H.PROFILE
        self.assertEqual((plan["before_s"],plan["after_s"],plan["window_s"],plan["period_ms"],plan["timeout_ms"]),
                         (5,15,60,250,180))
        self.assertEqual(plan["flows"],["target","witness","target_health","witness_health"])
        for src in [arm.runner(),comparison.runner(),arm.cleanup(),(arm.HERE/"invoke.sh").read_text()]:
            subprocess.run(["bash","-n"],input=src,text=True,check=True)
            if shutil.which("shellcheck"):
                subprocess.run(["shellcheck","-f","gcc","-S","warning","-"],input=src,text=True,check=True)

    def test_seal(self):
        raw=io.BytesIO()
        run="nv32h-01-1"
        with tarfile.open(fileobj=raw,mode="w") as tar:
            for name,b in (("x.json",b"{}"),("SHA256SUMS",(L.sha(b"{}")+"  ./x.json\n").encode())):
                member=tarfile.TarInfo(run+"/"+name)
                member.size=len(b)
                tar.addfile(member,io.BytesIO(b))
        src=raw.getvalue()
        self.assertEqual(L.archive(src,L.sha(src),run)["x.json"],b"{}")
        self.assertRaises(ValueError,L.archive,src,"0"*64,run)
        bad=src.replace(b"{}",b"[]",1)
        self.assertRaises(ValueError,L.archive,bad,L.sha(bad),run)
        self.assertRaises(ValueError,L.archive,src,L.sha(src),"nv32h-01-2")

    def test_watch_error(self):
        doc=case()
        test={"cni.log":b"\n"}
        for label in (doc["ns"]+"-np",doc["sys"]+"-np","anchors"):
            test[label+".window.json"]=pack(dict(begin=1,end=82*L.S))
            test[label+".snapshot.json"]=pack(dict(items=[],metadata=dict(resourceVersion="opaque_1")))
            test[label+".events.jsonl"]=b""
        test["anchors.events.jsonl"]=pack({"type":"ADDED"})+b"\n"
        self.assertEqual(len(pair.filters(test,doc,L.S)),64)
        for event in ("ADDED","ERROR","DELETED"):
            test[doc["ns"]+"-np.events.jsonl"]=pack({"type":event})+b"\n"
            self.assertRaises(ValueError,pair.filters,test,doc,L.S)
        test[doc["ns"]+"-np.events.jsonl"]=b""
        test["anchors.window.json"]=pack(dict(begin=1,end=80*L.S))
        self.assertRaises(ValueError,pair.filters,test,doc,L.S)

    def test_permissions(self):
        role={"role":{"reserved":False,"name":"nv32-testonly","permissions":[{"id":"rt_policy","write":True,"read":True}]}}
        authorize.validate_role(role,"nv32-testonly")
        role["role"]["permissions"].append({"id":"authorization","write":False,"read":True})
        self.assertRaises(authorize.Denied,authorize.validate_role,role,"nv32-testonly")
        op={"apikey":{"apikey_name":"bridge","role":"","role_domains":{"trial":["trg31-hc-a"]},
                      "expiration_type":"onehour","expiration_timestamp":3600}}
        self.assertEqual(authorize.validate_key(op,"bridge","trial",0),3600)
        for change in ({"role":"admin"},{"expiration_timestamp":9999},{"role_domains":{"trial":["other"]}}):
            altered=copy.deepcopy(op)
            altered["apikey"].update(change)
            self.assertRaises(authorize.Denied,authorize.validate_key,altered,"bridge","trial",0)

    def test_bootstrap(self):
        cm,settings=pod.render(HOST,"nv32-testonly","aks-node1","1"*36)["items"]
        spec=settings["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertNotIn("admin",[m["name"] for m in spec["containers"][0]["volumeMounts"]])
        self.assertIn("admin",[m["name"] for m in spec["initContainers"][0]["volumeMounts"]])
        for filename,src in cm["data"].items():
            if filename.endswith(".py"):compile(src,filename,"exec")
        self.assertTrue(cm["immutable"])

    def test_two_copies(self):
        self.assertRaises(ValueError,pair.read,dict(left="YQ==",right="Yg=="),None)

if __name__=="__main__":unittest.main()
