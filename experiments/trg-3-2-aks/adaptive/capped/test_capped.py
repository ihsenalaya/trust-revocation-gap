"""Offline checks for the D overlay, its derived Kubernetes objects and its reader."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import sys
import json
import math

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare
import context as build_context
DIGEST="sha256:"+"a"*64

class TestCapped(unittest.TestCase):
    def test_build(self):
        files=build_context.collect(AKS)
        self.assertEqual(len(files),25)
        self.assertNotIn("a32b2",repr(files.keys()))
        self.assertIn(prepare.binary.encode(),files["Dockerfile"])
        self.assertIn(b"python3 -I -B /cap/apply.py",files["Dockerfile"])

    def test_matrix(self):
        h=review.reader()
        baseline=compare.history(AKS,h)
        self.assertEqual(set(baseline),set(range(5,11)))
        ids=set()
        env=[dict(name=k,value=k) for k in render.KEYS]
        prev=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
                  spec=dict(serviceAccountName="q1-collector",containers=[dict(env=env)]))
        for i,k in enumerate((38,40,39,41,43,42),5):
            block=f"h{i:02}"
            opt=SimpleNamespace(registry="sample.azurecr.io",digest=DIGEST,revision="2"*40,node="n02",attempt=1,block=block)
            docs=list(render.render(opt,prev))
            self.assertEqual(len(docs),17)
            run=json.loads(docs[-2]["data"]["trial.json"])
            self.assertEqual((run["run"],run["family"]),(f"a32d-{block}-01","adaptive32d-hg-v1"))
            self.assertEqual((run["stimulus"],run["delay_ns"]),(i,0))
            arm,=run["items"]
            self.assertEqual((arm["arm"],arm["binary"],arm["rank"]),("A88D",prepare.binary,k))
            self.assertEqual(run["budget"],h.QUEUE[i-1]["budget_cpm"])
            self.assertEqual(run["budget"],h.QUEUE[k-1]["budget_cpm"])
            self.assertEqual(docs[-1]["spec"]["containers"][0]["image"],opt.registry+"/trg/adaptive88d@"+DIGEST)
            self.assertTrue('Path("/adaptive88d")' in docs[-2]["data"]["trial.py"])
            for x in docs:
                key=x["kind"],x["metadata"]["namespace"],x["metadata"]["name"]
                self.assertNotIn(key,ids)
                ids.add(key)
            assessments=[x["spec"] for x in docs if x["kind"]=="ArtifactTrustAssessment"]
            self.assertEqual(len(assessments),12)
            self.assertTrue(all(x["stalenessBudget"]==str(1080//run["budget"])+"s" and
                                x["schedulingStrategy"]=="Adaptive" and
                                set(x["enforcementPolicy"].values())=={"audit"} for x in assessments))
            self.assertEqual({x["artifactRef"].split(":")[-1] for x in assessments},{v[0] for v in h.PAIRS})
        self.assertIn('link["version_source"]=="1.0"',(dest/"review.py").read_text())

    def test_ceilings(self):
        for budget,gaps in [(120,(4510,6700,8600)),(180,(3010,4300,5560))]:
            periods=review.period88(budget,"Adaptive")
            self.assertTrue(all(v*g>0 and g*10**6<v<(1080//budget)*10**9 for v,g in zip(periods.values(),gaps)))
            starts=sorted(k*g for g in gaps for _ in range(4) for k in range(200))
            for w in (60,72):
                self.assertEqual(sum(4*math.ceil(1000*w/g) for g in gaps),w*budget//60)
                self.assertEqual(review.peak(starts,w*1000),w*budget//60)
        self.assertEqual(review.peak([0,60,120],60),1)

    def test_overhead(self):
        h=SimpleNamespace(BUDGET=180,lines=lambda v:v,bounds=lambda a:(a["n"],a["n"]+1))
        metrics=[{"result":{"lines":[]}}]*2
        ctx=dict(origin=20,cut=72*10**9+20,by=dict(metrics=metrics))
        gets=[dict(route="get",n=i) for i in range(195)]
        tr=[dict(method="GET",failed=False,code=404,path=p,start_clock_mono_ns=32) for p in (
            "/api/v1/namespaces/trg31-hc-a/configmaps/trustgap-fault-injection",
            "/api/v1/namespaces/trg31-hc-a/configmaps/other")]
        c=review.overhead(h,dict(access=gets,transport=tr),ctx,0)
        self.assertEqual((c["peak_get_60s"],c["source_get"],c["trace_peak_60s"]),(175,175,195))
        self.assertEqual((c["trace_within_60s_budget"],c["trace_within_72s_budget"]),(False,True))
        self.assertEqual((c["kubernetes_expected_fault_selector_404"],c["kubernetes_other_errors"]),(1,1))

    def test_reject(self):
        with self.assertRaises(FileExistsError):prepare.make(AKS,dest,DIGEST)
        with self.assertRaises(ValueError):prepare.make(AKS,dest,prepare.base.DIGEST)
        with self.assertRaises(ValueError):review.verify({"opening.json":b"{}"},{"opening.json":b"0"},"h05")
        with self.assertRaises(ValueError):review.verify({"x":b"a"},{"y":b"a"},"h05")
        with self.assertRaises(KeyError):layout.layout("h11",1)

if __name__=="__main__":
    AKS=Path(sys.argv.pop(1)).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)/"generated"
        prepare.make(AKS,dest,DIGEST)
        sys.path.insert(0,str(dest))
        import review,layout,render,compare,table
        unittest.main()
