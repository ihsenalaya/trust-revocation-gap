"""Offline scheduler, renderer, receipt, version separation and failure tests."""
from pathlib import Path
from types import SimpleNamespace
import copy,tempfile,sys,unittest,math,json

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare,context
DIGEST="sha256:"+"a"*64

class Fair(unittest.TestCase):
    def test_isolation(self):
        for old in (prepare.DIGEST_E,prepare.E.DIGEST_D,prepare.E.D.base.DIGEST):
            with self.assertRaises(ValueError):prepare.make(AKS,dest,old)
        self.assertIn("Test-A32FReplicaPair",(dest/"render.ps1").read_text())
        self.assertIn("a88/a32f-",(dest/"render.ps1").read_text())
        self.assertIn("f_trace_peak_72s",(dest/"compare.py").read_text())
        self.assertIn("/trg/adaptive88f@",(dest/"cleanup.py").read_text())
        for s in ("adaptive88d","adaptive88e","adaptive88f"):
            self.assertIn('Path("/'+s+'")',(dest/"trial.py").read_text())
        files=context.collect(AKS)
        self.assertEqual(len(files),29)
        self.assertIn("fair/fair_test.go",files)
        for pin in (prepare.E.D.binary,prepare.E.binary,prepare.binary):
            self.assertEqual(files["Dockerfile"].count(pin.encode()),2)
        for name,value in files.items():
            self.assertFalse(Path(name).is_absolute())
            self.assertNotIn("..",Path(name).parts)

    def test_render(self):
        h=review.reader()
        self.assertEqual(len(compare.history(AKS,h)),6)
        ids=set()
        env=[dict(name=k,value=k) for k in render.KEYS]
        prev=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
                  spec=dict(serviceAccountName="q1-collector",containers=[dict(env=env)]))
        for i,k in ((7,39),(9,43)):
            block=f"h{i:02}"
            opt=SimpleNamespace(registry="sample.azurecr.io",digest=DIGEST,revision="2"*40,node="n02",attempt=1,block=block)
            docs=list(render.render(opt,prev))
            self.assertEqual(len(docs),17)
            run=json.loads(docs[-2]["data"]["trial.json"])
            self.assertEqual((run["run"],run["family"]),(f"a32f-{block}-01","adaptive32f-hg-v1"))
            self.assertEqual((run["stimulus"],run["delay_ns"],run["budget"]),(i,0,120))
            arm,=run["items"]
            self.assertEqual((arm["arm"],arm["binary"],arm["rank"]),("A88F",prepare.binary,k))
            self.assertEqual(h.QUEUE[i-1]["budget_cpm"],h.QUEUE[k-1]["budget_cpm"])
            self.assertEqual(docs[-1]["spec"]["containers"][0]["image"],opt.registry+"/trg/adaptive88f@"+DIGEST)
            assessments=[x["spec"] for x in docs if x["kind"]=="ArtifactTrustAssessment"]
            self.assertEqual(len(assessments),12)
            self.assertTrue(all(x["stalenessBudget"]=="9s" and x["schedulingStrategy"]=="Adaptive" and
                                set(x["enforcementPolicy"].values())=={"audit"} for x in assessments))
            self.assertEqual({x["artifactRef"].split(":")[-1] for x in assessments},{v[0] for v in h.PAIRS})
            for x in docs:
                key=x["kind"],x["metadata"]["namespace"],x["metadata"]["name"]
                self.assertNotIn(key,ids)
                ids.add(key)
        for b in ("h05","h06","h08","h10"):
            with self.assertRaises(KeyError):layout.layout(b,1)

    def test_windows(self):
        self.assertEqual(list(review.period88(120,"Adaptive").values()),[4550000000,6840000000,8610000000])
        floors=[4510,6700,8600]
        starts=sorted(k*g for g in floors for _ in range(4) for k in range(200))
        for w in (60,72):
            self.assertEqual(sum(4*math.ceil(1000*w/g) for g in floors),w*2)
            self.assertEqual(review.peak(starts,w*1000),w*2)
        self.assertEqual(review.peak([0,60,120],60),1)

    def test_phase(self):
        h=review.reader()
        h.lines=lambda x:x
        h.multi_clock=lambda a:(a,a+1)
        slots=[dict(event="trg31_multi_dispatch",slot=i,attempt=1,wait_ns=1,
                    clock=100+x,due_ns=2+x) for i,x in enumerate([0]*5+[1710000000,3420000000,5130000000]+[0]*4)]
        test=lambda rows:review.phase_f(h,dict(multi_log=rows),dict(origin=6000000000))
        self.assertEqual(test(slots)["medium_release_ns"],[0,1710000000,3420000000,5130000000])
        for bad in [slots[:-1],slots[:7]+[dict(slots[7],due_ns=2)]+slots[8:],
                    [dict(slots[0],attempt=2)]+slots[1:]]:
            with self.assertRaises(ValueError):test(bad)

    def test_no_incomplete(self):
        for left,right in (({},{}),({"x":b"a"},{"y":b"a"}),({"opening.json":b"{}"},{"opening.json":b"0"})):
            with self.assertRaises((ValueError,KeyError)):review.verify(left,right,"h07")

if __name__=="__main__":
    AKS=Path(sys.argv.pop(1)).resolve()
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        dest=Path(tmp)/"generated"
        prepare.make(AKS,dest,DIGEST)
        sys.path.insert(0,str(dest))
        import review,layout,render,compare,table
        unittest.main()
