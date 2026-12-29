"""Negative regressions on in-memory copies of actual public evidence, never observations."""
import json,sys,unittest
from pathlib import Path
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base/'analyse/liaison'))
import verifier as v
class OnEvidence(unittest.TestCase):
    def setUp(self):
        self.a=json.loads((base/'export/instrument/observations/attempts.jsonl').read_bytes())
        self.s=self.a['liaison']['samples'][2]
    def refused(self):
        self.assertIsNone(v.inspect_samples(self.a)[2])
        with self.assertRaises(ValueError):v.verifier(self.a)
    def test_owner_without_agent_name(self):
        self.assertEqual(self.s['endpoint']['names'],[])
        self.assertEqual(len(v.verifier(self.a)['realizations']),6)
    def test_changed_owner(self):
        self.s['cep']['owners'][0]['uid']='U990001';self.refused()
    def test_owner_missing(self):
        self.s['cep']['owners']=[];self.refused()
    def test_pod_replaced(self):
        self.s['pod']['uid']='U990002';self.refused()
    def test_stale_attachment(self):
        self.s['endpoint']['attachment']='K990002';self.refused()
    def test_same_identity_new_endpoint(self):
        self.s['endpoint']['endpoint']+=1;self.refused()
    def test_stale_state(self):
        self.s['endpoint']['ready']=False;self.refused()
    def test_stale_revision(self):
        self.s['endpoint']['revision']-=1;self.refused()
    def test_policy_recreated(self):
        self.s['policy_list']['items'][0]['uid']='U990003';self.refused()
    def test_second_origin(self):
        self.s['repository']['rules'][1]['origins'][-1][1]='U990004';self.refused()
    def test_wrong_host(self):
        self.s['cep']['host']=self.s['client_cep']['host'];self.refused()
    def test_packet_removed(self):
        self.a['liaison']['packets'].pop()
        with self.assertRaises(ValueError):v.verifier(self.a)
if __name__=='__main__':unittest.main()
