"""Static contract checks on the actual pinned base. No cluster or actors invoked."""
import ast, sys, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import mount, compare

class Overlay(unittest.TestCase):
    def test_namespace_and_storage(self):
        src=mount.wave((ROOT.parent/"p3/wave.py").read_text())
        self.assertIn('if rank>1:paired(rank-1,prior_attempt,prior,rows,False)',src)
        self.assertIn('label=f"pf-{rank:02d}"',src)
        self.assertIn('PREFIX="d88p3fix"',src)
        self.assertIn('root=Path("/evidence/d88p3fix")',src)
        self.assertIn('kubeQPS=40,kubeBurst=60',src)
        self.assertIn('tauSeconds=3',src)
        self.assertNotIn('d88p3/',src)
        compile(src,"wave.py","exec")
        text=mount.evaluator((ROOT.parent/"p3/evaluate.py").read_text())
        self.assertIn("lease.replay",text)
        self.assertIn('f"pf-{doc',text)
        compile(text,"evaluate.py","exec")
    def test_fence_before_marker(self):
        src=mount.wave((ROOT.parent/"p3/wave.py").read_text())
        tree=ast.parse(src)
        wave,=[node for node in tree.body if getattr(node,"name",None)=="Wave"]
        measure,=[node for node in wave.body if getattr(node,"name",None)=="measure"]
        body=ast.get_source_segment(src,measure)
        order=['lease.fence(self)','out["measurement_started"]=True','self.event("barrier"','lease.transition(self,"release")']
        starts=[body.index(k) for k in order]
        self.assertEqual(starts,sorted(starts))
    def test_fail_closed_on_drift(self):
        with self.assertRaises(ValueError):mount.wave("")
        with self.assertRaises(ValueError):mount.evaluator("from src import p5_source")
    def test_separate_series(self):
        initial=compare.parse((ROOT.parent/"p3.csv").read_text(encoding="utf-8-sig"))
        a=compare.compare(initial,[])
        self.assertEqual(a["paired"],0)
        self.assertEqual(a["additional_primary_units"],0)
        self.assertTrue(all(not row["paired"] and row["corrected"] is None for row in a["comparisons"]))
        if initial:
            with self.assertRaises((ValueError,KeyError)):compare.compare(initial,initial)

if __name__=="__main__":unittest.main()
