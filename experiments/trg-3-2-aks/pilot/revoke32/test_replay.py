import json
from pathlib import Path
import tempfile
import sys
import unittest

DIR=Path(__file__).resolve().parent
sys.path.insert(0,str(DIR))
import replay


class ReplayTest(unittest.TestCase):
    def setUp(self):
        path=DIR/'evidence'/'trg32-rv-a02.json'
        self.data=json.loads(path.read_bytes())
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/path.name

    def reject(self):
        self.path.write_text(json.dumps(self.data))
        with self.assertRaises((ValueError, StopIteration)):
            replay.verify(self.path)

    def test_duplicates(self):
        rows=self.data['tcp']['client']
        rows.insert(2,rows[1])
        self.reject()

    def test_no_sensor(self):
        self.data['tcp']['witness'].pop()
        self.reject()

    def test_no_ingress_drop(self):
        for row in self.data['counts']:
            row['counts'][0]['Drops']=0
        self.reject()

    def test_no_hint(self):
        self.data['activation']['hint']=0
        self.reject()

    def test_early_timeout(self):
        x=next(x for x in self.data['tcp']['client'] if x.get('status')=='timeout')
        x['e']=x['s']+179999999
        self.reject()

    def test_persistent_reconnect(self):
        x=next(x for x in self.data['tcp']['client'] if x.get('f')=='ct_keep' and x['i']==19)
        x['p']+=1
        self.reject()

    def test_references_retained(self):
        rows=[replay.row(p) for p in (DIR/'evidence').glob('*.json')]
        self.assertEqual(len(rows),4)
        self.assertEqual(sum(r['delay_goal']=='FAIL' for r in rows),2)
        self.assertEqual(sum(r['post_T0_ok'] for r in rows),24)


if __name__=='__main__':
    unittest.main()
