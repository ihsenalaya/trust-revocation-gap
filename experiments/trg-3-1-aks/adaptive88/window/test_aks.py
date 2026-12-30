"""Contract tests. No cluster access and no acquisition rows."""
import json
from pathlib import Path
import sys
import types
import unittest
from fractions import Fraction

sys.path.insert(0,str(Path(__file__).resolve().parent))
import render, review
from layout import MATRIX,layout


def pod():
    return dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
        spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=k,value=k) for k in render.KEYS])]))


def options(block):
    return types.SimpleNamespace(registry="sample.azurecr.io",block=block,attempt=1,
        digest="sha256:"+"0"*64,revision="2"*40,node="n02")


class Tests(unittest.TestCase):
    def test_render(self):
        names=set()
        h=review.reader()
        for block in MATRIX:
            opt=options(block)
            d=layout(block,1)
            objects=list(render.render(opt,pod()))
            self.assertEqual(len(objects),43)
            self.assertFalse(any(o["kind"]=="Deployment" for o in objects))
            for o in objects:
                md=o["metadata"]
                key=md["namespace"],o["kind"],md["name"]
                self.assertNotIn(key,names)
                names.add(key)
            self.assertTrue(objects[-2]["immutable"])
            code=objects[-2]["data"]
            for filename,v in code.items():
                if filename.endswith(".py"):compile(v,filename,"exec")
            config=json.loads(code["trial.json"])
            self.assertEqual(config["items"],d["items"])
            for k,v in config["code"].items():self.assertEqual(render.sha(code[k].encode()),v)
            for x in d["items"]:
                self.assertEqual(h.QUEUE[x["rank"]-1]["budget_cpm"],d["budget"])
                h.select_rank(d["stimulus"])
                self.assertEqual(h.BUDGET,d["budget"])
                expected={v[0] for v in h.PAIRS}
                atas=list(render.assessments(config,x))
                self.assertEqual({a["spec"]["artifactRef"].split(":")[-1] for a in atas},expected)
                self.assertEqual({a["spec"]["stalenessBudget"] for a in atas},{str(h.tau_s(x["strategy"]))+"s"})
                self.assertTrue(all(set(a["spec"]["enforcementPolicy"].values())=={"audit"} for a in atas))

    def test_grid(self):
        for budget in (120,180):
            a=layout("n"+str(budget),1)
            self.assertEqual(a["stimulus"],45 if budget==120 else 47)
            self.assertEqual(a["delay_ns"],0)
            self.assertEqual({x["arm"] for x in a["items"]},{"U","A88","A88B"})
            self.assertEqual(len({x["binary"] for x in a["items"]}),3)
            self.assertFalse({x["rank"] for x in a["items"]}&{45,46,47,48,54,55,57,58})
            self.assertTrue(a["run"].startswith("a88b-"))
            got=review.period88(budget,"Adaptive")
            duty=sum(Fraction(240*10**9,p) for p in got.values())
            self.assertTrue(budget-Fraction(1,1000)<duty<=budget)
            self.assertEqual(got["High"],540*10**9//budget)
            self.assertEqual(got["Low"],1080*10**9//budget-250000000)

    def test_reject(self):
        for key,value in (("registry","bad"),("revision","bad"),("digest","tag"),("node","?")):
            o=options("n120")
            setattr(o,key,value)
            with self.assertRaises(ValueError):list(render.render(o,pod()))
        bad=pod()
        bad["status"]["phase"]="Running"
        with self.assertRaises(ValueError):list(render.render(options("n120"),bad))
        with self.assertRaises(ValueError):review.verify({"opening.json":b"{}"},{"opening.json":b"0"},"n120")
        h=review.reader()
        stamps=[[10**9+i*250000000,10**18+i*250000000,10**9+i*250000000] for i in range(481)]
        d=dict(identity="fixture",samples=stamps,count=481,pre_count=481,period_ns=250000000,
               error=None,threshold_ns=5000000,span_ns=0)
        h.clock(d,"fixture")
        stamps[-1][1]+=5000001
        d["span_ns"]=5000001
        with self.assertRaises(ValueError):h.clock(d,"fixture")


if __name__=="__main__":
    unittest.main()
