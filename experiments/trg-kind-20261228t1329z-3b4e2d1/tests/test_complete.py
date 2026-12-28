from unittest import TestCase
import json,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'tools'))
import complete,matrix
class Integrity(TestCase):
    def test_partial_pair(self):
        plan=json.loads((R/'plans/remaining.json').read_bytes())
        pair=[x for x in plan if x['exp']=='p5'][:2]
        self.assertEqual(len(complete.paired(pair,{pair[0]['id']})),1)
        self.assertEqual(complete.paired(pair,{t['id']for t in pair}),[])
        with self.assertRaises(ValueError):complete.paired(pair,{pair[-1]['id']})
    def test_alias_collision(self):
        p=json.loads((R/'plans/parent.yaml').read_bytes())
        p['main'][0]['id']='p2-plan-01'
        with self.assertRaises(ValueError):matrix.make(p)
    def test_bad_evidence(self):
        import tempfile
        with tempfile.TemporaryDirectory(dir=R/'tmp')as d:
            root=Path(d)
            a=root/'a'
            a.write_bytes(b'wrong')
            import reproduce
            with self.assertRaises(ValueError):reproduce.identical(a,root/'missing')
            with self.assertRaises(ValueError):reproduce.identical(a,R/'coverage.csv')
    def test_alias_preserves_plan(self):
        p=json.loads((R/'plans/parent.yaml').read_bytes())
        p2=matrix.make(p)[380:]
        self.assertEqual([x['trial']for x in p2],list(range(1,41)))
        self.assertEqual([x['id']for x in p2],[f'p2-plan-{k:02d}'for k in range(1,41)])
    def test_supplement_pairs(self):
        supp=json.loads((R/'plans/extras.json').read_bytes())
        self.assertEqual(len(supp),39)
        self.assertEqual(len({t['original_attempt']for t in supp}),39)
        self.assertEqual(complete.paired(supp,{t['id']for t in supp}),[])

