"""In-memory protocol validation, not a workload or a measurement."""
from pathlib import Path
import copy
import contextlib
import io
import hashlib
import json
import sys
import types
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fast2 as f
import profile2

original=(HERE.parent/"fast/test_fast.py")
body=original.read_bytes()
if hashlib.sha256(body).hexdigest()!="23aad589794638575ed2b16eefD29f56de1c4ab3cde02910fd57739c4b9e8edf".lower():
    raise ValueError("fixture drift")
src=body.decode().replace("import fast as ","import fast2 as ").replace("v32fast02","v32fast99").replace(
    "v32fast01","v32fast02").replace("f.context_fast.materialize","f.context_fast2.materialize")
src=src.replace('if i<2:', 'if i==1:')
test=types.ModuleType("test_fast2_parent")
test.__file__=str(original)
exec(compile(src,"parent-fixture","exec"),test.__dict__)
base=test.fixture
fx=test.fx
tick,S,MS=test.tick,test.S,test.MS

def fixture():
    sample,d,q=base()
    t=130*S
    q["withdrawal"][2]["data"]["operational"]="pending"
    q["withdrawal"][2]["rv"]="p"
    ata=copy.deepcopy(q["snapshots"][0]["assessment"])
    ata.update(before=tick(t+17*MS),after=tick(t+18*MS))
    q["withdrawal_ata"]=ata
    early=copy.deepcopy(q["fast_events"][0][1])
    early.update(sample=tick(t+2*MS))
    proof=dict(Generation=2,JournalRV="2",Digest=d["selected"],IDs=q["fast_origin"],Versions=["1","1"])
    cert=dict(event="trg32_fast",kind="certified",sample=tick(t-S+500),channel_rv="2",baseline=proof)
    d["early_events"]=[[tick(t-S+550),cert],[tick(t+2*MS+500),early]]
    barrier=copy.deepcopy(q["events"][0][1])
    barrier["UTC"]=t+800
    d["fences"]=[[tick(t+25_000),json.dumps(barrier)]]+d["fences"][-len(q["events"]):]
    row=dict(path="/api/v1/namespaces/trg31-hc-u/configmaps/trg31-decision",
        start_ns=t+400,headers_ns=t+450,code=200,failed=False,method="PUT")
    d["instrument"]["transport.jsonl"]=json.dumps(row)+"\n"+d["instrument"]["transport.jsonl"]
    return sample,d,q

test.fixture=fixture
TestParent=test.Test

class Early(unittest.TestCase):
    def test_initial(self):
        sample,d,q=fixture()
        out=f.verify(*fx.fx.archives(sample,d))
        self.assertTrue(out.get("confirmed_initial_pending"),out)
        self.assertEqual(out["channel_puts_after_restart"],1)
        self.assertEqual(out["first_channel_failures"],0)
        self.assertIsNone(out["hint_to_applied_ns"])
        self.assertEqual(out["initial_drain_pods"],2)
    def test_profile(self):
        sample,d,_=fixture()
        args=fx.fx.archives(sample,d)
        report=f.verify(*args)
        with contextlib.redirect_stdout(io.StringIO()):
            x=profile2.project(f,args,report)
        self.assertTrue(x["initial_pending"])
        self.assertEqual(x["n_put"],1)
        self.assertIsNone(x["empty_signal"])
        previous=json.loads((HERE.parents[1]/"results/drain/comparison.json").read_bytes())
        contrasts=profile2.compare(previous,x)
        self.assertEqual(set(contrasts["current_minus_reference"]),set(previous))
        with self.assertRaises(ValueError):
            profile2.compare(previous,dict(x,initial_pending=None))
        with self.assertRaises(ValueError):
            profile2.compare(previous,dict(x,after_empty_ns=[None,0]))

    def test_no_promotion(self):
        sample,source,_=fixture()
        for case in ("no-baseline","old-grant","replace","unready","unknown","early","failed","api-status",
                     "channel","grace","rv","was-absent","wrong-uid","wrong-horizon"):
            with self.subTest(case=case):
                d=copy.deepcopy(source)
                q=d["restart32"]
                cert=d["early_events"][0][1]["baseline"]
                e=d["early_events"][1][1]
                if case=="no-baseline": d["early_events"].pop(0)
                if case=="old-grant":cert["Digest"]="old"
                if case=="replace":cert["IDs"]=list(cert["IDs"][:-1])+["new"]
                if case=="unready":d["fences"][0][1]=d["fences"][0][1].replace('"Ready": true','"Ready": false')
                if case=="unknown":e["status_ok"]=False
                if case=="early":e["sample"]=tick(130*S)
                if case=="failed":e["operational"]="failed"
                if case=="api-status":q["withdrawal_ata"]["conditions"][0]["status"]="True"
                if case=="channel":q["withdrawal"][2]["data"]["operational"]="failed"
                if case=="grace":e["drain"]["Pods"][1]["Grace"]=0
                if case=="rv":q["withdrawal"][2]["rv"]="changed"
                if case=="was-absent":e["drain"]["Pods"].pop()
                if case=="wrong-uid":q["withdrawal_ata"]["uid"]="other"
                if case=="wrong-horizon":e["drain"]["Pods"][0]["DeleteAt"]+=1
                try:out=f.verify(*fx.fx.archives(sample,d))
                except ValueError:continue
                self.assertNotEqual(out["drain_test"],"PASS",out)

if __name__=="__main__":unittest.main(argv=[sys.argv[0],*fx.fx.tail],verbosity=2)
