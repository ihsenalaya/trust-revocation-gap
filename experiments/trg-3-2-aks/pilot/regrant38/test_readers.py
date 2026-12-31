"""Negative software checks against a copy of the public evidence."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay


class Verification(unittest.TestCase):
    def setUp(self):
        self.p=replay.ROOT/'proof'/'trg32-rx-a381a.json'
        self.data=json.loads(self.p.read_bytes())
        self.tcp=self.data['tcp']
        self.args={k:self.data['authority'][k] for k in replay.FIELDS}

    def run_check(self):
        return replay.check.verify(self.tcp,**self.args)

    def test_interruption_preserved(self):
        r=self.run_check()
        self.assertEqual(r['verdict'],'FAIL')
        self.assertEqual(r['summary']['primary_post_allow_strict_n'],68)
        self.assertEqual(r['summary']['primary_post_allow_strict_ok'],65)
        self.assertEqual(r['summary']['primary_delayed_n_strict'],20)
        self.assertIn('ct_keep:post_allow_interruption',r['failed'])

    def test_truncated(self):
        self.tcp['client'].pop()
        self.assertRaises(ValueError,self.run_check)

    def test_duplicate(self):
        rows=self.tcp['target']
        rows.insert(1,next(x for x in rows if x['k']=='fast'))
        self.assertRaises(ValueError,self.run_check)

    def test_wrong_role(self):
        self.tcp['witness'][0]['role']='client'
        self.assertRaises(ValueError,self.run_check)

    def test_inverted_bounds(self):
        self.args['grant_ns']=self.args['allow_hi_ns']+1
        self.assertRaises(ValueError,self.run_check)

    def test_absent_receiver(self):
        r=self.tcp['target']
        r.remove(next(x for x in r if x['k']=='rx' and x['f']=='ct_new'))
        self.assertRaises(ValueError,self.run_check)


if __name__=='__main__':
    unittest.main()
