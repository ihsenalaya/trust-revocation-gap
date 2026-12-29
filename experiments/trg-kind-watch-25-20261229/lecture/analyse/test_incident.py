"""Le reçu technique ne peut devenir une issue principale ou autoriser une autre phase."""
import sys,unittest,json
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent))
import incident
class Refus(unittest.TestCase):
    def setUp(self):
        self.a=dict(id='A000029',incident='I27',origin=dict(campaign='trg-kind-20261228t1329z-3b4e2d1',retry_of=None,
            stage='main',trial=27,version='2.5-kind'),phase='acquisition',version='2.5-kind',stage='main',trial=27,
            private=dict(causal=None,error_type='JSONDecodeError',p2=None,replayed=False,status='invalid'),probes=[])
        self.slot=dict(trial=27,placement='inter',arm='quarantine')
    def refuse(self):
        with self.assertRaises(ValueError):incident.invalid(self.a,self.slot)
    def test_only_incident(self):
        r=incident.invalid(self.a,self.slot)
        self.assertEqual((r['status'],r['p2'],r['recovery']),('invalid',None,None))
    def test_no_pass(self):
        self.a['private']['status']='ok';self.refuse()
    def test_no_replayed(self):
        self.a['private']['replayed']=True;self.refuse()
    def test_no_recycle(self):
        self.a['id']='A000030';self.refuse()
    def test_other_phase(self):
        self.a['phase']='instrument';self.refuse()
    def test_foreign_slot(self):
        self.slot['trial']=28;self.refuse()
    def test_mixed(self):
        self.a['probes']=[{}];self.refuse()
    def test_recovered_result(self):
        self.a['private']['p2']='REACHABILITY_LOSS';self.refuse()
    def test_missing_piece(self):
        raw=Path.read_bytes
        def damaged(p):
            x=raw(p)
            if p.name!='incident-27-index.json':return x
            data=json.loads(x);data['files'].popitem()
            return json.dumps(data).encode()
        with patch.object(Path,'read_bytes',damaged):self.refuse()
    def test_false_prior(self):
        self.a['origin']['retry_of']='A000028';self.refuse()
if __name__=='__main__':unittest.main()
