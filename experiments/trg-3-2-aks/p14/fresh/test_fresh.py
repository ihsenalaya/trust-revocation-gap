"""Synthetic fixtures derived from the P14 software tests. Never used as evidence."""
import copy
import inspect
import json
from pathlib import Path
import sys
import types
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fresh as f
import restart3_test as prev

S=10**9
MS=S//1000
tick=prev.tick
P=HERE.parent
ROOT=prev.ROOT
fx=types.ModuleType("fresh_fixture")
fx.__file__=str(P/"restart_test.py")
exec(compile((P/"restart_test.py").read_text(encoding="utf-8").split("class Control(")[0]
             .replace('CASE="v32restart01"','CASE="v32fresh01"')
             .replace('import restart as k','import fresh as k'),"fresh_fixture","exec"),fx.__dict__)
# One real fixture signing key for the source, a separate one for the journal.
# Build a grant, a committed renewal, a withdrawal and ordered API receipts.
src=(P/"test32.py").read_text(encoding="utf-8")
src=src.replace("v32demo",f.ATTEMPT).replace("return sample,d","return sample,d,key")
src=src.replace("    plan=d[\"plan\"]",'''    t0=128*10**9
    for name in ("signed","access","operator"):
        d[name].insert(0,copy.deepcopy(d[name][0]))
    d["signed"][0][2]["statement"]["version"]=t0+1
    d["signed"][0][0:2]=[sample.stamp(t0+1),sample.stamp(t0+2)]
    d["access"][0][:2]=[sample.stamp(t0+30),sample.stamp(t0+40)]
    d["access"][1][0]=sample.stamp(t0+10**9)
    d["operator"][0]=[sample.stamp(t0+500),json.dumps(dict(json.loads(d["operator"][0][1]),
        mono_before_ns=t0+100,mono_after_ns=t0+300,utc_ns=t0+200))]
    plan=d["plan"]''')
src=src.replace('("grant" if i==1 else "revoke")','("grant" if i==1 else ("renew" if i==2 else "revoke")),issued_at=date(t)')
src=src.replace('Action="" if i==1','Action="" if i<=2').replace('generation="2"','generation="3"')
exec(compile(src,"fresh_test32","exec"),fx.oldtest.__dict__)
fx.oldtest.ROOT=ROOT

def trial():
    sample,d,key=fx.setup()
    run=fx.points(d,key)
    _,old,template=prev.trial()
    d["clock_join"]=old["clock_join"]
    d["controller_clock"]=old["controller_clock"]
    d["armed"]=tick(128*S+990*MS)
    d["selected"]=d["signed"][-2][2]["payload_sha256"]
    t=130*S
    def group(pos,at):
        ev=d["commits32"][pos][1]
        rec=json.loads(ev["data"]["record"])
        ch=dict(d["terminal32"][2]["data"],state=rec["State"],generation=str(ev["generation"]),
                decidedAt=rec["Decided"],expiresAt=rec["Expires"])
        return [dict(uid=fx.oldtest.JOURNAL,rv=ev["rv"],data=value,
                     before=tick(at+i*100),after=tick(at+i*100+10)) for i,value in enumerate(
                         (ev["data"],dict(record=ev["data"]["record"]),ch,ev["data"]))]
    d["grant_reads"]=[group(1,t-S+700)]
    d["terminal32"]=group(2,150*S+50*MS)
    run["withdrawal"]=group(2,t+15*MS)
    run["start"]=tick(t+10*MS)
    run["original"].update(before=tick(t+12*MS),after=tick(t+13*MS))
    run["first_stop"].update(before=tick(t+35*MS),after=tick(t+40*MS))
    run["launch"]=tick(t+50*MS)
    run["child"].update(before=tick(t+51*MS),after=tick(t+52*MS))
    run["requests"]=copy.deepcopy(template["requests"])
    run["events"]=copy.deepcopy(template["events"])
    run["stale"]=copy.deepcopy(template["stale"])
    body=d["signed"][-2][2]
    first=t+500*MS
    for i,req in enumerate(run["requests"]):
        req.update(payload=d["selected"],response_sha256=f.sha(f.pack(body)),bytes=len(f.pack(body)))
        if not i:
            req["begin"].update(before=tick(first),after=tick(first+10))
            req["end"].update(before=tick(first+20),after=tick(first+30))
            req.update(write=tick(first+15),sent=tick(first+16))
            run["events"][0][0]=tick(first+200)
            run["events"][0][1]["UTC"]=first+90
            run["stale"][0][0]=tick(first+50*MS)
    d["fences"].extend([[a,json.dumps(b)] for a,b in run["events"]])
    for name in ("quiet","final","second_stop"):
        run[name]=template[name]
    rows=[json.loads(line.replace("v32restart03","v32fresh01")) for line in
          template["instrument"]["transport.jsonl"].splitlines()]
    for i,row in enumerate(rows):
        if i<6:
            u=t+110*MS+i*MS
            row["start_ns"]=row["start_clock_mono_ns"]=u
            row["headers_ns"]=row["headers_clock_mono_ns"]=u+500
        elif i==6:
            row["start_ns"]=row["start_clock_mono_ns"]=first+10*MS
            row["headers_ns"]=row["headers_clock_mono_ns"]=first+20*MS
        if "/deployments/" in row["path"]:
            row["path"]=row["path"].replace("/api/v1/","/apis/apps/v1/")
        if "/artifacttrustassessments/" in row["path"]:
            row["path"]=row["path"].replace("/api/v1/","/apis/trust.trustgap.io/v1alpha1/")
    raw="".join(json.dumps(row)+"\n" for row in rows)
    run["instrument"]["transport.jsonl"]=raw
    for q in run["quiet"]:
        q["sha256"]=f.sha(raw.encode())
    for s in run["snapshots"]:
        s["assessment"]["conditions"][0]["message"]="generation=3 operational=applied"
    return sample,d,run


class Checks(unittest.TestCase):
    def test_api(self):
        for name in ("render","receipt","verify","cleanup"):
            self.assertEqual(inspect.signature(getattr(f,name)),inspect.signature(getattr(f.v3,name)))
        for x in ("v32restart03","v32fresh02"):
            with self.assertRaises(ValueError):
                f.identity(f.UNIT,x,f.IMAGE,f.BINARY,None)
        with self.assertRaises(ValueError):
            f.identity(f.UNIT,f.ATTEMPT,f.IMAGE,f.BINARY,"v32restart03")
        template=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
             spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=x,value=x) for x in
             ("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")])]))
        call=(ROOT,f.IMAGE,f.BINARY,fx.oldtest.CLUSTER,fx.oldtest.NAMESPACE,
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
                self.assertLess(collector.index("fresh_confirm(t,run)\n        restart_stop"),collector.index("t.proc=start32(t,key"))
                self.assertLess(collector.index("join_clock(self)"),collector.index("return evaluate(data)"))
                self.assertNotIn("RESTART_PREVIOUS",collector)
            else:
                self.assertEqual(old,new)

    def test_full(self):
        sample,d,run=trial()
        args=fx.archives(sample,d)
        out=f.verify(*args)
        self.assertEqual(out["restart_test"],"PASS",out)
        self.assertFalse(out["counts_towards_p14"])
        self.assertEqual(out["signed_ttl_ns"],3*S)
        self.assertEqual(out["first_read_age_ns"],S+500*MS+29)
        self.assertEqual(out["remaining_lower_ns"],S+445*MS+1)
        receipt=f.receipt(*args)
        receipt["uids"]=[fx.oldtest.CLUSTER,fx.oldtest.NAMESPACE]
        self.assertTrue(f.cleanup(receipt,ROOT))

    def test_freshness_boundary(self):
        _,d,run=trial()
        expiry=d["signed"][-2][2]["statement"]["version"]+3*S
        for delta in (-1,0,1,2*S):
            run["stale"][0][0]=tick(expiry-f.U+delta)
            if delta<0:
                out=f.evidence(d,run,lambda p:p)
                self.assertEqual(out["remaining_lower_ns"],1)
            else:
                with self.assertRaisesRegex(ValueError,"challenge-expired"):
                    f.evidence(d,run,lambda p:p)

    def test_failed_checks(self):
        sample,d,run=trial()
        for case in ("expiry","not-read","socket","recovery","write","handoff","stale","missing","reversal"):
            with self.subTest(case=case):
                x=copy.deepcopy(d)
                rec=x["restart32"]
                if case=="expiry": rec["stale"][0][0]=tick(133*S)
                if case=="not-read": x["access"].pop(1)
                if case=="socket": rec["requests"][0]["end"]["rx"]=1
                if case=="recovery": rec["withdrawal"][0]["rv"]="drift"
                if case=="write": rec["instrument"]["transport.jsonl"]=rec["instrument"]["transport.jsonl"].replace("GET","DELETE",1)
                if case=="handoff": rec["original"]["pid"]=rec["child"]["pid"]
                if case=="stale": rec["requests"][0]["payload"]=x["signed"][0][2]["payload_sha256"]
                if case=="missing": rec["stale"].pop(0)
                if case=="reversal": rec["snapshots"][1]["assessment"]["state"]="TRUSTED"
                out=f.verify(*fx.archives(sample,x))
                self.assertEqual(out["restart_test"],"FAIL" if case=="reversal" else "INCONCLUSIVE",out)
        a,b,*tail=fx.archives(sample,d)
        with self.assertRaisesRegex(ValueError,"backup"):
            f.verify(a,dict(b,**{"opening.json":b"{}"}),*tail)

if __name__=="__main__":
    unittest.main(argv=[sys.argv[0],*fx.tail],verbosity=2)
