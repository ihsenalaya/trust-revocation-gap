"""Régressions en mémoire. Les seules références sont les tableaux publiables."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare as c


class Public(unittest.TestCase):
    def setUp(self):
        self.items={p.name:p.read_bytes() for p in (c.HERE/'C09').glob('*.csv')}

    def test_deadlines(self):
        self.assertEqual(c.selection(121*c.NS),0)
        self.assertEqual(c.selection(121*c.NS+1),1)
        for t in (123*c.NS,123*c.NS+1,123*c.NS-1):
            i=c.selection(t)
            self.assertLess((i-1)*c.STEP,t-121*c.NS)
            self.assertGreaterEqual(i*c.STEP,t-121*c.NS)
            self.assertLess((i+479)*c.STEP,t-c.NS)
            self.assertGreaterEqual((i+480)*c.STEP,t-c.NS)

    def test_real_references(self):
        for n,native,matched in [(9,54,54),(10,52,48)]:
            p=c.get(n)
            r=c.aggregate(*p)
            q={(e['phase'],e['actor']):e for e in r}
            self.assertEqual(q['decision','target']['failed'],native)
            self.assertEqual(q['matched','target']['failed'],matched)
            self.assertEqual(q['matched','target']['n'],1920)
            self.assertEqual(q['matched','witness']['failed'],0)
            self.assertEqual(p[0]['matched_trusted_commits'],30)
            self.assertEqual(p[0]['matched_pending'],6)

    def test_unknown_pair(self):
        self.assertRaises(ValueError,c.contrast,c.get(9),c.get(10))

    def test_missing_block(self):
        self.items['blocks.csv']=b''.join(self.items['blocks.csv'].splitlines(True)[:-1])
        self.assertRaises(ValueError,c.validate,9,self.items)

    def test_missing_flow(self):
        rows=c.tab(self.items['flows.csv'])
        rows[-1]=rows[-2]
        self.items['flows.csv']=c.encode(rows)
        self.assertRaises(ValueError,c.validate,9,self.items)

    def test_tampered(self):
        for key,new in [('source_sha256','8'*64),('matched_first_slot',0),('T2_lo_ns',1),
                        ('decision_ns',10**18),('guard_ns',6_000_000)]:
            entry=self.items.copy()
            row,=c.tab(entry['summary.csv'])
            row[key]=new
            entry['summary.csv']=c.encode([row])
            self.assertRaises(ValueError,c.validate,9,entry)

    def test_new_only_if_published(self):
        seen=False
        for n in (11,12):
            if not (c.HERE/f'C{n}').exists():continue
            seen=True
            a,b=c.get(21-n),c.get(n)
            diff=c.contrast(a,b)
            self.assertLessEqual(diff['T2_delta_lo_ns'],diff['T2_delta_hi_ns'])
            self.assertEqual(diff['successor_n'],1920 if b[0]['matched'] else None)
            changed=dict(b[0],prior_generation=0)
            self.assertRaises(ValueError,c.contrast,a,(changed,*b[1:]))
        if not seen:self.skipTest('no signed live projection')


if __name__=='__main__':
    unittest.main()
