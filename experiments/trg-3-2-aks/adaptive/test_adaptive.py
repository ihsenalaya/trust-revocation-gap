"""Offline checks. No cluster or Blob requests and no acquisition files."""
from fractions import Fraction
from pathlib import Path
import json
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare,compare

def opt(block):
    return SimpleNamespace(block=block,attempt=1,registry="sample.azurecr.io",digest=prepare.DIGEST,
                           revision="2"*40,node="n02")

def previous():
    return dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
                spec=dict(serviceAccountName="q1-collector",containers=[
                    dict(env=[dict(name=k,value=k) for k in render.KEYS])]))

class Tests(unittest.TestCase):
    def test_existing(self):
        h=review.reader()
        baseline=compare.history(aks,h)
        self.assertEqual([(n,a["classes"]["Low"]["over_tau"]) for n,a in baseline.items()],
                          [(5,27),(6,26),(7,18),(8,25),(9,16),(10,23)])
        self.assertEqual(sum(a["classes"]["Low"]["gaps"] for a in baseline.values()),280)

    def test_grid(self):
        seen=set()
        h=review.reader()
        for block in layout.MATRIX:
            d=layout.verify_inputs(opt(block))
            self.assertEqual(d["stimulus"],int(block[1:]))
            self.assertEqual(d["delay_ns"],0)
            x,=d["items"]
            self.assertEqual(x["binary"],layout.WINDOW)
            self.assertNotIn(x["rank"],range(1,14))
            budget=h.QUEUE[d["stimulus"]-1]["budget_cpm"]
            h.select_rank(x["rank"])
            self.assertEqual(h.BUDGET,budget)
            self.assertEqual(d["budget"],budget)
            objects=list(render.render(opt(block),previous()))
            self.assertEqual(len(objects),17)
            self.assertTrue(objects[-1]["spec"]["containers"][0]["image"].endswith("/trg/adaptive88b@"+prepare.DIGEST))
            self.assertEqual(json.loads(objects[-2]["data"]["trial.json"])["items"],[x])
            for o in objects:
                m=o["metadata"]
                key=m["namespace"],m["name"],o["kind"]
                self.assertNotIn(key,seen)
                seen.add(key)
            atas=[o["spec"] for o in objects if o["kind"]=="ArtifactTrustAssessment"]
            self.assertEqual(len(atas),12)
            self.assertEqual({a["artifactRef"].split(":")[-1] for a in atas},{v[0] for v in h.PAIRS})
            self.assertEqual({a["stalenessBudget"] for a in atas},{str(1080//budget)+"s"})
            self.assertEqual({a["schedulingStrategy"] for a in atas},{"Adaptive"})
            self.assertTrue(all(set(o["enforcementPolicy"].values())=={"audit"} for o in atas))
            self.assertFalse(any(o["kind"]=="Deployment" for o in objects))

    def test_sources(self):
        for block,offsets in (("r05-r07",[36,38,47]),("r08-r10",[49,60,61])):
            d=json.loads((aks/"runs/p5-direct"/block/"rejeu.json").read_bytes())
            self.assertEqual([(a["version_source"],a["source_position"]) for p in d["pairs"]
                for a in p["arms"] if a["strategy"]=="Adaptive"], [("1.0",k) for k in offsets])
        self.assertIn('link["version_source"]=="1.0"', (dest/"review.py").read_text())

    def test_budgets(self):
        for budget in (120,180):
            periods=review.period88(budget,"Adaptive")
            self.assertLessEqual(sum(Fraction(240*10**9,x) for x in periods.values()),budget)
            self.assertEqual(periods["High"],540*10**9//budget)
            self.assertEqual(periods["Low"],1080*10**9//budget-250000000)

    def test_sliding(self):
        self.assertEqual(review.peak([0,2,60,61,62],60),3)
        self.assertEqual(review.peak([0,60,120],60),1)
        self.assertEqual(review.peak([0,59,59],60),3)
        self.assertEqual(review.peak(list(range(121)),121),121)

    def test_reject(self):
        for key,val in (("registry","?"),("revision","bad"),("node","/"),("digest","sha256:"+"0"*64)):
            o=opt("h05")
            setattr(o,key,val)
            with self.assertRaises(ValueError):list(render.render(o,previous()))
        bad=previous()
        bad["status"]["phase"]="Running"
        with self.assertRaises(ValueError):list(render.render(opt("h05"),bad))
        with self.assertRaises(ValueError):review.verify({"opening.json":b"{}"},{"opening.json":b"0"},"h05")
        with self.assertRaises(ValueError):review.verify({"x":b"a"},{"y":b"a"},"h05")
        with self.assertRaises(KeyError):layout.layout("h11",1)

    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):prepare.make(aks,dest)

if __name__=="__main__":
    aks=Path(sys.argv.pop(1)).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)/"generated"
        prepare.make(aks,dest)
        sys.path.insert(0,str(dest))
        import review,layout,render
        unittest.main()
