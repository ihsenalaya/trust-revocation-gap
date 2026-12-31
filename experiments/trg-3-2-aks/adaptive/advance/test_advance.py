"""Rerun D's offline contract tests on E, adding isolation and timing checks."""
from fractions import Fraction
from pathlib import Path
import tempfile
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare
import context
import series
import diagnose
from prepare import one

def inherit():
    t=context.checked("test_capped.py").split('if __name__=="__main__":')[0]
    t=one(t,"len(files),25","len(files),27")
    t=one(t,"prepare.base.DIGEST","prepare.D.base.DIGEST")
    t=t.replace("A88D","A88E").replace("adaptive88d","adaptive88e")
    t=t.replace("a32d-","a32e-").replace("adaptive32d-hg-v1","adaptive32e-hg-v1")
    exec(compile(t,"D_contract","exec"),globals())

inherit()

class Advance(unittest.TestCase):
    def test_reject_incomplete(self):
        for docs in ([],[{"block":"h05"}]*6,[{"block":f"h{i:02}"} for i in range(10,4,-1)]):
            with self.assertRaises(ValueError):series.summarize(docs,DIGEST)
        with self.assertRaises(ValueError):diagnose.read(HERE/"binary.sha256")

    def test_isolation(self):
        for other in (prepare.DIGEST_D,prepare.D.base.DIGEST):
            with self.assertRaises(ValueError):prepare.make(AKS,dest,other)
        self.assertIn('Path("/adaptive88d")', (dest/"trial.py").read_text())
        self.assertIn('Path("/adaptive88e")', (dest/"trial.py").read_text())
        self.assertIn("e_trace_peak_72s",(dest/"compare.py").read_text())
        self.assertIn("a88/a32e-", (dest/"review.py").read_text())
        for s in ("New-A32EManifest","Test-A32EReplicaPair","a88/a32e-","trg/adaptive88e@"):
            self.assertIn(s,(dest/"render.ps1").read_text())
        self.assertIn("/trg/adaptive88e@",(dest/"cleanup.py").read_text())
        files=context.collect(AKS)
        docker=files["Dockerfile"].decode()
        self.assertIn("python3 -I -B /advance/overlay.py",docker)
        for pin in (prepare.D.binary,prepare.binary):
            self.assertEqual(docker.count(pin),2)
        for name in ("advance/advance_test.go","advance/overlay.py"):
            self.assertIn(name,files)
    def test_rates(self):
        for b,old,new in ((120,(4550,6750,8750),(4550,6840,8610)),(180,(3050,4350,5750),(3050,4460,5570))):
            self.assertEqual(review.period88(b,"Adaptive"),dict(zip(("High","Medium","Low"),[n*10**6 for n in new])))
            rate=lambda v:sum(Fraction(240000,n) for n in v)
            self.assertLess(rate(new),rate(old))
            self.assertLess(rate(old),b)
            self.assertEqual(new[0],old[0])
            self.assertTrue(new[0]<new[1]<new[2]<old[2])
        with self.assertRaises(ValueError):review.period88(180,"PeriodicUniform")
    def test_reject_d(self):
        for i in range(5,11):
            x=layout.layout(f"h{i:02}",1)
            self.assertTrue(x["items"][0]["uid"].startswith("a32e-h"))
            self.assertEqual(x["items"][0]["binary"],prepare.binary)
            self.assertNotEqual(x["items"][0]["binary"],prepare.D.binary)

if __name__=="__main__":
    AKS=Path(sys.argv.pop(1)).resolve()
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        dest=Path(tmp)/"generated"
        prepare.make(AKS,dest,DIGEST)
        sys.path.insert(0,str(dest))
        import review,layout,render,compare,table
        unittest.main()
