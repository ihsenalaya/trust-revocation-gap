"""Offline checks only. The generated examples are never sent to any endpoint."""
from pathlib import Path
import base64
import contextlib
import copy
import inspect
import io
import json
import sys
import tempfile
import types
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fast3 as f
import clockcheck as c

older=types.ModuleType("fast03_fixture")
older.__file__=str(HERE/"test_fast2.py")
s=Path(older.__file__).read_text().split("class Early(")[0]
s=s.replace("import fast2 as ","import fast3 as ").replace('"v32fast01","v32fast02"','"v32fast01","v32fast03"')
exec(compile(s,"fixture","exec"),older.__dict__)

def synthetic(nodes=("test-a","test-b"),lo=50,hi=120):
    uids=[c.sha(bytes([i])) for i in range(4)]
    nodes=[c.sha(i.encode()) for i in nodes]
    source=c.sha(b"source")
    a=dict(role="target",node=nodes[0],uid=uids[0],peer=[uids[1],source],rows=[])
    b=dict(role="probe",node=nodes[1],uid=uids[1],peer=[uids[0]],rows=[])
    for i in range(12):
        t=1_000_000_000+i*20_000_000
        x=[t+10_000_000]*3
        a["rows"].append([i,x])
        b["rows"].append([i,[x[0]-hi]*3,x,[x[0]-lo]*3])
    return f.pack(dict(name=c.NAME,script=c.SCRIPT,nodes=nodes,target=a,probe=b,uids=uids,source=source))

class Cases(unittest.TestCase):
    def test_runtime_socketpair(self):
        # Real HTTP parser and response stream over a socketpair. No routed traffic.
        import socket,queue,threading,http.server,http.client
        q=queue.Queue()
        done=threading.Event()
        client_ip="192.0.2.8"
        class Server:
            def __init__(self,address,handler):self.handler=handler
            def __enter__(self):return self
            def __exit__(self,*args):done.set()
            def handle_request(self):
                with q.get(timeout=3) as sock:
                    self.handler(sock,(client_ip,40001),self)
        class Client(http.client.HTTPConnection):
            def connect(self):
                sock,other=socket.socketpair()
                self.sock=sock
                q.put(other)
        def scope(role):
            code=Path(c.__file__).with_name("clock_runtime.py").read_text()
            printed=[]
            obj={"__name__":"test_runtime"}
            exec(compile(code,"clock_runtime","exec"),obj)
            env=dict(ROLE=role,ADDRESS="10.1.1.1",NODE=role,POD_UID=("b" if role=="target" else "c")*36)
            obj.update(http=types.SimpleNamespace(server=types.SimpleNamespace(HTTPServer=Server,
                       BaseHTTPRequestHandler=http.server.BaseHTTPRequestHandler),
                       client=types.SimpleNamespace(HTTPConnection=Client)),
                       os=types.SimpleNamespace(environ=env),print=lambda line,flush:printed.append(line))
            return obj["run"],printed
        target,tlog=scope("target")
        probe,plog=scope("probe")
        thread=threading.Thread(target=target)
        thread.start()
        probe()
        thread.join(timeout=3)
        self.assertTrue(done.is_set())
        t,p=map(json.loads,(tlog[-1],plog[-1]))
        doc=f.pack(dict(name=c.NAME,script=c.SCRIPT,nodes=[t["node"],p["node"]],
                   uids=[t["uid"],p["uid"],"d"*64,"e"*64],source=c.sha(client_ip.encode()),
                   target=t,probe=p))
        self.assertLess(len(base64.b64encode(doc)),9400)
        self.assertEqual(c.review(doc,doc)["observed"],12)

    def test_scoped(self):
        pol,pods=c.objects("trg31test.azurecr.io",["aks-one","aks-two"])
        for role in pods:
            p=pods[role]["spec"]
            self.assertFalse(p["automountServiceAccountToken"])
            self.assertTrue(p["securityContext"]["runAsNonRoot"])
            self.assertFalse(any(k in p for k in ("hostPID","hostNetwork","volumes")))
            self.assertEqual(len(pol[role]["spec"]["ingress"]),int(role=="target"))
            self.assertEqual(len(pol[role]["spec"]["egress"]),int(role=="probe"))
        with self.assertRaises(ValueError):c.objects("trg31test.azurecr.io",["aks-one"]*2)
        script=c.render("trg31test.azurecr.io",["aks-one","aks-two"])
        self.assertNotIn("delete",script)
        a=synthetic()
        self.assertIn("preconditions",c.cleanup(a,a))
        self.assertNotIn("@0@",c.cleanup(a,a))
        with self.assertRaises(ValueError):c.cleanup(a,a+b"x")

    def test_offset(self):
        for lo,hi,ok in [(0,c.U,True),(-c.U,0,True),(-c.U-1,0,False),(0,c.U+1,False),
                         (6048000,6308000,False),(-138270,6102296,False)]:
            v=synthetic(lo=lo,hi=hi)
            r=c.review(v,v)
            self.assertEqual((r["low_ns"],r["high_ns"],r["within"]),(lo,hi,ok))
            if not ok:
                with self.assertRaises(ValueError):f.binding(v,["test-a","test-b"])
        for issue in ("drop","repeat","peer","cross"):
            v=json.loads(synthetic())
            if issue=="drop":v["target"]["rows"].pop()
            if issue=="repeat":v["probe"]["rows"][-1][0]=10
            if issue=="peer":v["probe"]["peer"][0]="a"*64
            if issue=="cross":v["probe"]["rows"][5][2][0]-=1
            a=f.pack(v)
            with self.assertRaises(ValueError):c.review(a,a)

    def test_previous_only(self):
        from unittest.mock import patch
        import gzip
        sample,d,_=older.fixture()
        d["plan"].update(attempt=f.PREVIOUS,retry_of=None)
        for k in ("commit","t0","uids"):d.pop(k,None)
        for k in ("access","operator","signed","api"):d[k]=[]
        for n in d["nodes"].values():
            s=json.loads(synthetic(lo=6048000,hi=6308000))
            n["before"]["offset"]=[x[1:] for x in s["probe"]["rows"]]
        raw=gzip.compress(f.pack(d),mtime=0)
        receipt=f.pack(dict(unit=f.UNIT,attempt=f.PREVIOUS,status="invalid",stage="clock",error="offset",raw_sha256=f.sha(raw)))
        prev={"raw.json.gz":raw,"result.json":receipt,"opening.json":f.pack(dict(input=f.sha(f.pack(d["plan"])),instance="2"*64))}
        args=(prev,dict(prev),f.UNIT,f.PREVIOUS,f.BINARY,f.IMAGE,older.fx.fx.oldtest.CLUSTER,older.fx.fx.oldtest.NAMESPACE,older.fx.ROOT)
        with self.assertRaises(ValueError):f.predecessor(*args) # not the pinned incident
        with patch.object(f,"RAW",f.sha(raw)),patch.object(f,"RESULT",f.sha(receipt)):
            self.assertEqual(f.predecessor(*args)["offset_ns"][0],[6048000,6308000])
            args[1]["result.json"]+=b"x"
            with self.assertRaises(ValueError):f.predecessor(*args)

    def test_permission(self):
        for key in ("verify","cleanup","receipt","render"):
            self.assertEqual(inspect.signature(getattr(f.v2,key)),inspect.signature(getattr(f,key)))
        with self.assertRaises(ValueError):f.identity(f.UNIT,f.ATTEMPT,f.IMAGE,f.BINARY,None)
        with self.assertRaises(ValueError):f.v2.identity(f.UNIT,f.ATTEMPT,f.IMAGE,f.BINARY,f.PREVIOUS)
        env=[dict(name=k,value=k) for k in ("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID",
                                            "TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")]
        old=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
             spec=dict(serviceAccountName="q1-collector",containers=[dict(env=env)]))
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            path=Path(tmp)/"input"
            call=(older.fx.ROOT,f.IMAGE,f.BINARY,older.fx.fx.oldtest.CLUSTER,older.fx.fx.oldtest.NAMESPACE,
                  ["--attempt",f.ATTEMPT,"--retry-of",f.PREVIOUS,"--unit",f.UNIT,
                   "--registry","trg31test.azurecr.io","--nodes","aks-one","aks-two","--clock-proof",str(path)],
                   f.pack(old))
            path.write_bytes(synthetic(("aks-one","aks-two")))
            out=f.render(*call)
            cm,=[x for x in out["items"] if x["kind"]=="ConfigMap" and x["metadata"]["namespace"]=="trg-q1"]
            p=json.loads(cm["data"]["input.json"])
            self.assertEqual(p["attempt"],f.ATTEMPT)
            self.assertEqual(p["retry_of"],f.PREVIOUS)
            self.assertEqual(p["retry_proof"]["raw_sha256"],f.RAW)
            path.write_bytes(synthetic())
            with self.assertRaises(ValueError):f.render(*call)
            path.write_bytes(synthetic(("aks-one","aks-two"),6048000,6308000))
            with self.assertRaises(ValueError):f.render(*call)

    def test_retry(self):
        sample,d,q=older.fixture()
        d["plan"].update(retry_of=f.PREVIOUS,retry_proof=f.binding(synthetic(),d["plan"]["nodes"]))
        args=older.fx.fx.archives(sample,d)
        r=f.verify(*args)
        self.assertEqual(r["drain_test"],"PASS",r)
        self.assertEqual(r["retry_of"],f.PREVIOUS)
        ticket=f.receipt(*args)
        with self.assertRaises(ValueError):f.cleanup(ticket,older.fx.ROOT) # synthetic non-UUID subjects
        ticket["uids"]=[older.fx.fx.oldtest.CLUSTER,older.fx.fx.oldtest.NAMESPACE]
        self.assertIn("p14",f.cleanup(ticket,older.fx.ROOT))
        with contextlib.redirect_stdout(io.StringIO()):
            profile=f.profile().project(f,args,r)
        self.assertEqual(profile["attempt"],f.ATTEMPT)
        for k in ("retry","initial","proof","clock"):
            other=copy.deepcopy(d)
            plan=other["plan"]
            if k=="retry":plan["retry_of"]=None
            if k=="initial":other["early_events"][-1][1]["operational"]="failed"
            if k=="proof":plan["retry_proof"]["result_sha256"]="a"*64
            if k=="clock":
                v=synthetic(lo=6048000,hi=6308000)
                plan["retry_proof"].update(clock_sha256=f.sha(v),clock_b64=base64.b64encode(v).decode())
            try:result=f.verify(*older.fx.fx.archives(sample,other))
            except ValueError:continue
            self.assertNotEqual(result.get("drain_test"),"PASS",k)

if __name__=="__main__":
    unittest.main(argv=[sys.argv[0],*older.fx.fx.tail],verbosity=2)
