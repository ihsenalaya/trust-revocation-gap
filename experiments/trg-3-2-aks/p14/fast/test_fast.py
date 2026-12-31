"""Negative software tests isolated from the registered AKS experiment."""
from pathlib import Path
import copy
import inspect
import json
import sys
import types
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fast as f

src=(f.P/"fresh/test_fresh.py").read_text().split("class Checks(")[0]
src=src.replace("v32fresh01","v32fast01").replace("import fresh as ","import fast as ")
fx=types.ModuleType("fast_fixture")
fx.__file__=str(f.P/"fresh/test_fresh.py")
exec(compile(src,"fresh-software-only","exec"),fx.__dict__)
MS=1_000_000
S=f.S
tick=fx.tick

def fixture():
    # Adapt the existing in-memory signed fixture only. No human data.
    sample,d,q=fx.trial()
    d["plan"].update(collector_image=d["plan"]["registry"]+"/trg/p1432fast@sha256:"+f.IMAGE,build_inputs=f.CONTEXT)
    q["fast_origin"]=["deploy","ata","rs","u0","u1"]
    q["fast_events"]=[]
    t=130*S
    for a in d["api"]:
        a["action"]="evict" if a["status"]=="REVOKED" else None
        for p in a["items"]:
            p.update(pod_rv="1",delete_at=None,deletion_grace=None)
    d0=next(i for i,a in enumerate(d["api"]) if a["a"][1]>=t)
    for i in range(1,5):
        row=d["api"][d0+i]
        row.update(items=copy.deepcopy(d["api"][d0]["items"]),applied=False)
        for p in row["items"]:
            p.update(deleting=True,delete_at="1970-01-01T00:02:40Z",deletion_grace=30)
        for key in ("cri","linux"):
            frames=d["nodes"]["test-a"]["frames"]
            frames[d0+i][key][2]=copy.deepcopy(frames[d0][key][2])
    for a in d["api"]:
        a["status_end"]=a["b"]
    q["withdrawal"][2]["data"]["operational"]="failed"
    first=q["snapshots"][0]
    first["public"]["data"]["operational"]="pending"
    first["public"]["rv"]="p"
    first["assessment"]["conditions"][0].update(status="False",message="generation=3 operational=pending")
    pods=[dict(UID=x,Owner="rs",RV="1",Grace=30,DeleteAt=160*S) for x in ("u0","u1")]
    proof=dict(Pods=pods,RS="rs",Assessment="ata",Deployment="deploy",Until=160*S,JournalRV="3",
        Generation=3,Observed=3,DeploymentGeneration=3)
    calls=list(map(json.loads,q["instrument"]["transport.jsonl"].splitlines()))
    path="/api/v1/namespaces/trg31-hc-u/configmaps/trg31-decision"
    for i,(stamp,ev) in enumerate(q["events"]):
        at=ev["UTC"]+30*MS
        e=dict(sample=tick(at),event="trg32_fast",kind="published",operational="applied" if i else "pending",
               status_ok=True,channel_rv="3" if i else "p",generation=3,journal_rv="3",drain=None if i else proof)
        q["fast_events"].append([tick(at+1000),e])
        if i<2:
            calls.append(dict(path=path,start_ns=at-4000,headers_ns=at-2000,start_clock_mono_ns=at-4000,
                  headers_clock_mono_ns=at-2000,code=200,failed=False,method="PUT",sequence=len(calls)+1))
    raw="".join(json.dumps(x)+"\n" for x in calls)
    q["instrument"]["transport.jsonl"]=raw
    for a in q["quiet"]:
        a.update(sha256=f.sha(raw.encode()),count=len(calls))
    return sample,d,q


class Test(unittest.TestCase):
    def test_api(self):
        for name in ("render","receipt","verify","cleanup"):
            self.assertEqual(inspect.signature(getattr(f,name)),inspect.signature(getattr(f.fresh,name)))
        for x in ("v32fresh01","v32fast02"):
            with self.assertRaises(ValueError): f.identity(f.UNIT,x,f.IMAGE,f.BINARY,None)
        self.assertEqual(f.context_fast.materialize(fx.ROOT,None),f.CONTEXT)
        template=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
             spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=x,value=x) for x in
             ("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")])]))
        call=(fx.ROOT,f.IMAGE,f.BINARY,fx.fx.oldtest.CLUSTER,fx.fx.oldtest.NAMESPACE,
              ["--unit",f.UNIT,"--attempt",f.ATTEMPT,"--registry","trg31test.azurecr.io","--nodes","aks-one","aks-two"],
              f.pack(template))
        before=f.r.render(*call)
        after=f.render(*call)
        self.assertEqual(len(after["items"]),16)
        for old,new in zip(before["items"],after["items"]):
            if new["kind"]=="ConfigMap" and new["metadata"]["namespace"]=="trg-q1":
                data=new["data"]
                self.assertEqual({name for name in data if data[name]!=old["data"][name]},{"collect.py","input.json"})
                collector=data["collect.py"]
                self.assertIn('env["TRG32_FAST_ORIGIN"]',collector)
                self.assertLess(collector.index("join_clock(self)"),collector.index("return evaluate(data)"))
            elif new["kind"]=="Pod" and new["metadata"]["namespace"]=="trg-q1":
                old["spec"]["containers"][0]["image"]="trg31test.azurecr.io/trg/p1432fast@sha256:"+f.IMAGE
                self.assertEqual(old,new)
            else: self.assertEqual(old,new)

    def test_full(self):
        sample,d,q=fixture()
        args=fx.fx.archives(sample,d)
        out=f.verify(*args)
        self.assertEqual(out["restart_test"],"INCONCLUSIVE",out)
        self.assertEqual(out["restart_reason"],"scope-changed")
        self.assertEqual(out["drain_test"],"PASS",out)
        self.assertFalse(out["counts_towards_p14"])
        self.assertEqual((out["pending_cycles"],out["applied_cycles"],out["extra_lists"]),(1,3,0))
        receipt=f.receipt(*args)
        receipt["uids"]=[fx.fx.oldtest.CLUSTER,fx.fx.oldtest.NAMESPACE]
        self.assertTrue(f.cleanup(receipt,fx.ROOT))

    def test_reject(self):
        sample,d,q=fixture()
        for case in ("expiry","not-pending","new-id","grace","missing","failed","status","clock","reversal"):
            with self.subTest(case=case):
                x=copy.deepcopy(d)
                rec=x["restart32"]
                event=rec["fast_events"][0][1]
                if case=="expiry": rec["stale"][0][0]=tick(133*S)
                if case=="not-pending": event["drain"]=None
                if case=="new-id": event["drain"]["Pods"][0]["UID"]="alien"
                if case=="grace": event["drain"]["Pods"][0]["Grace"]=0
                if case=="missing": rec["fast_events"].pop()
                if case=="failed": event["operational"]="failed"
                if case=="status": event["status_ok"]=False
                if case=="clock": event["sample"][1]-=10_000_000
                if case=="reversal": rec["snapshots"][1]["assessment"]["state"]="TRUSTED"
                out=f.verify(*fx.fx.archives(sample,x))
                self.assertEqual(out["drain_test"],"FAIL" if case=="reversal" else "INCONCLUSIVE",out)
        a,b,*tail=fx.fx.archives(sample,d)
        with self.assertRaisesRegex(ValueError,"backup"):
            f.verify(a,dict(b,**{"opening.json":b"{}"}),*tail)

if __name__=="__main__":
    unittest.main(argv=[sys.argv[0],*fx.fx.tail],verbosity=2)
