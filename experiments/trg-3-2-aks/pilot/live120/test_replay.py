"""Checks on generated test fixtures only. Does not read an acquisition."""
import sys,unittest,copy
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay_live as q
import types
base=types.SimpleNamespace()
r=q.m.continuation_code()
f=(HERE.parent/'resume08/test_replay08.py').read_text()
base.__dict__.update(unittest=unittest,r=types.SimpleNamespace(**r))
exec(f[f.index('def sample('):f.index('    def test_signed_payload_conditions')],base.__dict__)

class Tests(unittest.TestCase):
    def setUp(self):
        x=base.TestRetries()
        x.setUp()
        self.events=copy.deepcopy(x.events)
        self.trace=q.m.continuation_code()['read_traces']
        self.journal={202:({'state':'TRUSTED'},{'record_sha256':'202'},None,'202')}

    def replay(self):
        return q.mixed(self.events,self.journal,self.trace(self.events))

    def test_scopes(self):
        for n in (11,12):
            x=q.reader(n,None,{})
            self.assertEqual(x.signed.RUN,q.scope(n))
            self.assertEqual(x.expected_run,q.tag(n))

    def test_mixed(self):
        r,=self.replay()
        self.assertEqual((r['reauthorized'],r['generation_delta']),(True,1))
        self.events.pop()
        r,=self.replay()
        self.assertEqual((r['reauthorized'],r['retry_seq']),(False,None))

    def test_failed_advance(self):
        self.events[2]['generation']=201
        with self.assertRaises(ValueError):self.replay()

    def test_bad_record(self):
        self.events[2]['record_sha256']='bad'
        with self.assertRaises(ValueError):self.replay()

    def test_bad_proof(self):
        self.events[2]['proof_sha256']='bad'
        with self.assertRaises(ValueError):self.replay()

    def test_four_reads(self):
        self.events[1]['read32']['gets'].pop()
        with self.assertRaises(ValueError):self.replay()

    def test_deny(self):
        self.events[1]['allow']=True
        with self.assertRaises(ValueError):self.replay()

    def test_revoked(self):
        self.journal[202][0]['state']='REVOKED'
        with self.assertRaises(ValueError):self.replay()

    def test_coverage(self):
        a,b=1_000_000_000,20_000_000_000
        def row(s,t,seq,outcome):
            return dict(seq=seq,attempt_ns=s,result_ns=t,outcome=outcome)
        r=q.window([row(a+q.EPS,2*a,1,'ok'),row(2*a,3*a,2,'timeout'),row(4*a,5*a,3,'ok'),row(6*a,7*a,4,'closed'),row(18*a,b-q.EPS,5,'ok')],a,b)
        es=q.previous.stream_summary(r,0,b,q.EPS)['episodes']
        self.assertEqual([x['right_censored'] for x in es],[False,True])

if __name__=='__main__':unittest.main()
