from pathlib import Path
import tempfile,unittest,sys,json,subprocess
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import lab,preflight
class Local(unittest.TestCase):
    def test_bad_inventory_never_calls_api(self):
        with tempfile.TemporaryDirectory()as d:
            p=Path(d)
            (p/'permit.json').write_text('{}')
            with patch.object(subprocess,'run')as call:
                with self.assertRaises(ValueError):lab.Lab(p,'0'*64)
                call.assert_not_called()
    def test_key_and_scope(self):
        obj=dict(kind='Ingress',apiVersion='networking.k8s.io/v1',metadata={'name':'blue','namespace':'trg31-bg'})
        self.assertEqual(lab.key(obj),('Ingress','trg31-bg','blue'))
        self.assertEqual(lab.resource(obj),'ingress.networking.k8s.io/blue')
    def test_isolation_key(self):
        with self.assertRaises(ValueError):lab.channel('../abc',2)
        with self.assertRaises(KeyError):lab.channel('abc',4)
        self.assertEqual(json.loads(lab.channel('check-1',2)[-1]),{'run':'check-1','action':'switch','seq':2})
    def test_identity_change(self):
        t=lab.Lab.__new__(lab.Lab)
        obj=dict(kind='Service',apiVersion='v1',metadata={'name':'blue','namespace':lab.NS,'uid':'replacement'})
        t.owned={lab.key(obj):'original'}
        t.raw=lambda *a:obj
        with self.assertRaises(ValueError):t.live(obj)
    def test_threshold(self):
        for shift in (0,5_000_000,5_000_001):
            s=[[i*250_000_000]*3 for i in range(481)]
            s[311][1]+=shift
            if shift<=5_000_000:self.assertEqual(preflight.clock(s),shift)
            else:
                with self.assertRaises(ValueError):preflight.clock(s)
    def test_missing(self):
        with self.assertRaises(ValueError):preflight.clock([])
if __name__=='__main__':unittest.main()
