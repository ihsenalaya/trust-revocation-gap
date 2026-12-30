"""In-memory validation of the off-matrix restart control. No cluster or Blob client."""
import argparse
import copy
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import types
import unittest

HERE=Path(__file__).parent.resolve()
sys.path.insert(0,str(HERE))
import restart as k

S=10**9
CASE="v32restart01"
parser=argparse.ArgumentParser()
parser.add_argument("--aks-root",type=Path,default=k.r.context.AKS)
parser.add_argument("--linux-loopback",action="store_true")
args,tail=parser.parse_known_args()
ROOT=args.aks_root.resolve()
unit=k.UNIT
oldtest=types.ModuleType("test32_fixture")
oldtest.__file__=str(HERE/"test32.py")
src=Path(oldtest.__file__).read_text(encoding="utf-8")
exec(compile(src.replace("v32demo",CASE).replace("return sample,d","return sample,d,key"),
             "test32-fixture","exec"),oldtest.__dict__)
oldtest.ROOT=ROOT

def setup():
    sample,d,key=oldtest.prepare()
    plan=d["plan"]
    lib,_=k.r.parent(ROOT)
    plan.update(version=k.STRATUM,fixed_binary=k.BINARY,retry_of=None,
                scripts={n:k.sha(v.encode()) for n,v in k.code(lib,k.BINARY).items()},
                collector_image=plan["registry"]+"/trg/p1432@sha256:"+k.IMAGE)
    d.update(binary=k.BINARY,source_uid=oldtest.JOURNAL)
    return sample,d,key


def points(d,key):
    stamp=lambda t:[t]*3
    def proc(pid,at):
        return dict(pid=pid,ticks=pid*10,boot=oldtest.CLUSTER,parent=2,cpu=8,state="S",
                    pod="2"*64,before=stamp(at),after=stamp(at+5))
    def stop(at):
        return dict(before=stamp(at),after=stamp(at+100),alive=True,drained=True,rc=0)
    rv=d["commits32"][-1][1]
    stale=d["signed"][-2][2]
    fields=dict(instance="2"*64,pid=11,ticks=110,verdict=rv["record_sha256"],
                challenge=stale["payload_sha256"],binary=k.BINARY,scope=rv["scope_sha256"])
    import base64
    ticket=base64.b64encode(key.sign(b"TRG32/restart/v1\n"+k.pack(fields))).decode()
    methods=[]
    for i,suffix in enumerate(("configmaps/trg31-anchor","configmaps/trg31-decision",
            "configmaps/p14-"+CASE,"configmaps/trustgap-controlled-evidence",
            "artifacttrustassessments/p14-work","deployments/p14-work")):
        ns="trg31-hc-a" if i==2 else "trg31-hc-u"
        methods.append(dict(method="GET",path="/api/v1/namespaces/"+ns+"/"+suffix,code=200,failed=False,
                start_ns=154*S+20*i,headers_ns=154*S+20*i+10))
    run=d["restart32"]=dict(start=stamp(151*S),original=proc(10,151*S+10),first_stop=stop(152*S),
        launch=stamp(153*S),child=proc(11,153*S+100),final=proc(11,162*S),second_stop=stop(163*S),
        finish=stamp(165*S),key_receipt=ticket,binary=k.BINARY,errors=[],events=[],stale=[],
        requests=[],snapshots=[],instrument={"transport.jsonl":"".join(json.dumps(e)+"\n" for e in methods)})
    def sock(t):
        return dict(before=stamp(t),after=stamp(t+10),inode=555,fd=8,pid=11,ticks=110,rx=0)
    for i,a in enumerate((155*S,156*S)):
        run["requests"].append(dict(seq=i,server=18773,port=20123,begin=sock(a),write=stamp(a+15),sent=stamp(a+16),
             end=sock(a+20),bytes=len(k.pack(stale)),payload=stale["payload_sha256"],acked=0,
             response_sha256=k.sha(k.pack(stale))))
        run["events"].append([stamp(a+200),dict(Event="trg31_scale_fence",Deployment="deploy",Generation=3,
            Observed=3,Ready=True,Live=0,UTC=a+90,Sets=[dict(UID="rs",Generation=4,Observed=4,Desired=0,RV="s")])])
    for a in (151*S+100,155*S+400,157*S,161*S,164*S):
        obj={}
        terminal=d["terminal32"]
        for name,val in zip(("journal","anchor","public"),terminal):
            obj[name]=copy.deepcopy(val)
        obj["anchor"]["policy_uid"]="policy"
        obj["assessment"]=dict(uid="ata",rv="3",generation=1,observed=1,state="REVOKED",action="evict",
             conditions=[dict(type="TRG31Applied",status="True",reason="APIReconciliation",
                              observedGeneration=1,message="generation=2 operational=applied")])
        obj["deployment"]=dict(uid="deploy",rv="4",generation=3,observed=3,desired=0,scaled="true")
        obj["source"]=dict(uid=d["source_uid"],rv="5",immutable=True,
             data=dict(baseURL="http://127.0.0.1:18773",trustedPublicKeyB64=d["scope32"]["SourceKeyB64"]))
        obj["policy"]=dict(uid="policy",rv="6",spec=dict(policyTypes=["Ingress","Egress"],
             podSelector=dict(matchLabels={"trg31.io/target":"p14-work"})),owners=[
             dict(controller=True,kind="ArtifactTrustAssessment",apiVersion="trust.trustgap.io/v1alpha1",
                  name="p14-work",uid="ata")])
        obj["journal_after"]=copy.deepcopy(terminal[-1])
        for i,row in enumerate(obj.values()):
            row.update(before=stamp(a+100*i),after=stamp(a+100*i+50))
        run["snapshots"].append(obj)
    return run


def archives(sample,d,collection="recorded"):
    a=sample.copies(d)
    a["result.json"]=k.pack(dict(json.loads(a["result.json"]),restart_collection=collection))
    return a,dict(a),unit,CASE,k.BINARY,k.IMAGE,oldtest.CLUSTER,oldtest.NAMESPACE,ROOT


class Control(unittest.TestCase):
    def test_exact_render(self):
        template=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
             spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=x,value=x) for x in
             ("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")])]))
        call=(ROOT,k.IMAGE,k.BINARY,oldtest.CLUSTER,oldtest.NAMESPACE,
              ["--unit",unit,"--attempt",CASE,"--registry","trg31test.azurecr.io","--nodes","aks-one","aks-two"],
              k.pack(template))
        baseline=k.r.render(*call)
        new=k.render(*call)
        self.assertEqual(len(new["items"]),16)
        for obj,orig in zip(new["items"],baseline["items"]):
            if obj["kind"]=="ConfigMap" and obj["metadata"]["namespace"]=="trg-q1":
                data=obj["data"]
                p=json.loads(data["input.json"])
                self.assertEqual(p["attempt"],CASE)
                self.assertEqual(p["scripts"],{f:k.sha(body.encode()) for f,body in data.items() if f!="input.json"})
                self.assertEqual({name for name in data if data[name]!=orig["data"][name]},{"collect.py","input.json"})
                self.assertIn("restart_control(trial,result)",data["collect.py"])
                self.assertNotIn("seed=",data["collect.py"])
                compile(data["collect.py"],"rendered","exec")
            else:self.assertEqual(obj,orig)
        self.assertEqual(k.base.r.STRATUM,k.r.STRATUM)

    def test_reject_foreign(self):
        for bad in (("p1-long-01",CASE,k.IMAGE,k.BINARY,None),(unit,"v32restart02",k.IMAGE,k.BINARY,None),
                    (unit,CASE,k.IMAGE,"a"*64,None),(unit,CASE,k.IMAGE,k.BINARY,"another"),
                    (unit,"v32restart00",k.IMAGE,k.BINARY,None)):
            with self.assertRaises(ValueError):k.identity(*bad)
        k.identity(unit,"v32restart02",k.IMAGE,k.BINARY,CASE)

    def test_scoped_cleanup(self):
        receipt=dict(unit=unit,attempt=CASE,instance="2"*64,uids=[oldtest.CLUSTER,oldtest.NAMESPACE],
          source=oldtest.JOURNAL,files={n:"f"*64 for n in ("opening.json","raw.json.gz","result.json")},
          opening="3"*64,two_equal=True)
        text=k.cleanup(receipt,ROOT)
        self.assertIn("record trg31-hc-a rolebindings",text)
        self.assertNotIn("record trg31-hc-a configmaps",text)
        with self.assertRaises(ValueError):k.cleanup(dict(receipt,attempt="v32abc"),ROOT)

    def test_separate_terminal(self):
        sample,d,key=setup()
        run=points(d,key)
        a=archives(sample,d)
        result=k.verify(*a)
        self.assertEqual((result["status"],result["replacement_test"],result["restart_test"]),("ok","PASS","PASS"))
        self.assertTrue(k.receipt(*a)["two_equal"])
        a[1]["result.json"]+=b" "
        with self.assertRaises(ValueError):k.verify(*a)
        run["snapshots"][-2]["assessment"]["state"]="TRUSTED"
        self.assertEqual(k.verify(*archives(sample,d,"incident"))["restart_test"],"FAIL")

    def test_incomplete(self):
        sample,d,key=setup()
        run=points(d,key)
        self.assertEqual(k.verify(*archives(sample,d,"incident"))["restart_test"],"INCONCLUSIVE")
        d["api"][-1]["items"]=[dict(uid="foreign",rs="rs",cid=None,running=False)]
        result=k.verify(*archives(sample,d))
        self.assertEqual(result["replacement_test"],"FAIL")
        self.assertEqual(result["restart_test"],"INCONCLUSIVE")

    def test_not_just_get_or_ack(self):
        sample,d,key=setup()
        run=points(d,key)
        for fault in ("key","drain","inode","owner","sha","fence","api","stop","gen","clock","journal","policy","traces"):
            with self.subTest(fault=fault):
                x=copy.deepcopy(d)
                y=x["restart32"]
                read=y["requests"][0]
                if fault=="key":y["key_receipt"]="AAAA"
                if fault=="drain":read["end"]["rx"]=1
                if fault=="inode":read["end"]["inode"]+=1
                if fault=="owner":read["end"]["pid"]+=1
                if fault=="sha":read["response_sha256"]="f"*64
                if fault=="fence":y["events"][0][1]["Ready"]=False
                if fault=="api":y["snapshots"][-1]["assessment"]["action"]=""
                if fault=="stop":y["first_stop"]["alive"]=False
                if fault=="gen":y["snapshots"][1]["public"]["data"]["generation"]="42"
                if fault=="clock":y["finish"][1]+=k.NEAR+1
                if fault=="journal":y["snapshots"][1]["journal"]["rv"]="reset"
                if fault=="policy":y["snapshots"][1]["policy"]["spec"]["ingress"]=[{}]
                if fault=="traces":y["instrument"]["transport.jsonl"]=""
                with self.assertRaises(Exception):k.restart_proof(x,"2"*64)


@unittest.skipUnless(args.linux_loopback and sys.platform=="linux","Linux loopback opt-in")
class LiveSocket(unittest.TestCase):
    def test_pid_and_read_queue(self):
        lib,_=k.r.parent(ROOT)
        sys.path.insert(0,str(lib.PARENT))
        module=types.ModuleType("rendered_collect")
        module.__file__=str(lib.PARENT/"collect.py")
        exec(compile(k.code(lib,k.BINARY)["collect.py"],"<test>","exec"),module.__dict__)
        run=dict(requests=[],errors=[])
        evidence=dict(payload_sha256="b"*64)
        t=types.SimpleNamespace(lock=threading.RLock(),replay_gate=threading.Event(),log=lambda *_:None,
                                data=dict(restart32=run,signed=[[None,None,evidence],None]))
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def do_GET(self): module.restart_answer(t,self)
        proc_code="""import http.client,time
http=http.client.HTTPConnection('127.0.0.1',18773,timeout=3)
for i in range(2):
    http.request("GET","/local")
    response=http.getresponse()
    assert response.status==200 and response.read()
    time.sleep(.25)
http.close()"""
        with http.server.ThreadingHTTPServer(("127.0.0.1",18773),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,args=(.01,),daemon=True)
            worker.start()
            try:
                with subprocess.Popen([sys.executable,"-I","-B","-c",proc_code]) as p:
                    t.proc=p
                    t.replay_gate.set()
                    self.assertEqual(p.wait(timeout=6),0)
                    self.assertFalse(run["errors"])
                    a,b=run["requests"]
                    self.assertEqual(a["begin"]["pid"],p.pid)
                    self.assertEqual(a["begin"]["inode"],b["end"]["inode"])
                    self.assertEqual(a["end"]["rx"],0)
                    self.assertEqual(b["acked"],0)
            finally:
                server.shutdown()
                worker.join(1)


if __name__=="__main__":
    unittest.main(argv=[sys.argv[0],*tail])
