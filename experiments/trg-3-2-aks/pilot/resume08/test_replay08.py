"""C08 replay checks. Unit traces test rejection predicates only. No cluster I/O."""
import argparse
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay08 as r

WORK=PIN=None

def sample(seq,g,at,granted=True):
    stamp=at*1_000_000
    return dict({k:'same' for k in r.SAME},seq=seq,generation=g,deadline_boot_ns=11_000_000_000,
                boot_ns=stamp,record_sha256=str(g),proof_sha256=str(g),expires_at_ns=12_000_000_000,decided_at_ns=g,
                mono_lo_ns=stamp-1,mono_hi_ns=stamp,mono_ns=stamp,utc_ns=stamp,active_lo_ns=stamp-3,active_hi_ns=stamp-2,
                pending=False,expired=False,applied=True,updated=True,allow=granted,
                reason='allowed' if granted else 'decision_unavailable')

def diagnostic(at,stage,retry=None):
    count=7 if stage=='verified' else 4
    gets=[dict(step=k,before_ns=at+2*i+1,after_ns=at+2*i+2,ok=True)
          for i,k in enumerate(r.GETS[:count])]
    data=dict(stage=stage,start_ns=at,end_ns=at+17,gets=gets)
    if retry is not None:data.update(retry_of=retry)
    return data

class TestRetries(unittest.TestCase):
    def setUp(self):
        self.events=[sample(1,201,100),sample(2,201,200,False),sample(3,202,400)]
        self.events[1]['read32']=diagnostic(133_000_000,'channel_mixed')
        self.events[2].update(read32=diagnostic(325_000_000,'verified',2),
                              requested_mono_ns=325_000_001,received_mono_ns=325_000_014)

    def test_signed_payload_conditions(self):
        x=r.read_traces(self.events)
        self.assertEqual((x['unavailable'],x['retries_observed'],x['granted_newer']),(1,1,1))

    def test_unavailable_not_retried(self):
        x=r.read_traces(self.events[:2])
        self.assertEqual(x['status'],'no_signed_retry_observed')
        self.assertEqual(x['unavailable'],1)

    def test_never_credit_missing_diagnostic(self):
        self.events[1].pop('read32')
        with self.assertRaisesRegex(ValueError,'read32_missing'):r.read_traces(self.events)

    def test_reopened_old_generation(self):
        for k in r.LEASE:self.events[2][k]=self.events[1][k]
        with self.assertRaisesRegex(ValueError,'same_generation_reopened'):r.read_traces(self.events)

    def test_pending_never_grants(self):
        self.events[2]['pending']=True
        with self.assertRaisesRegex(ValueError,'agent_grant'):r.read_traces(self.events)

    def test_expired_old_deadline(self):
        self.events[0]['deadline_boot_ns']=self.events[1]['deadline_boot_ns']=600_000_000
        self.events[2]['boot_ns']=600_000_000
        with self.assertRaisesRegex(ValueError,'retry_grant'):r.read_traces(self.events)

    def test_changes(self):
        for path,value in [
            ((1,'read32','stage'),'channel_fence'),((1,'read32','stage'),'invented'),
            ((2,'read32','retry_of'),1),((2,'read32','start_ns'),324_999_999),
            ((2,'read32','gets',4,'ok'),False),((2,'read32','gets',6,'step'),'journal'),
            ((2,'read32','gets',1,'before_ns'),1),((2,'read32','gets',1,'ok'),1),
            ((2,'read32','end_ns'),401_000_000),((2,'session'),'changed'),((2,'pod_uid'),'changed'),
            ((1,'allow'),True),((2,'received_mono_ns'),325_000_012)]:
            with self.subTest(path=path):
                data=copy.deepcopy(self.events)
                at=data
                for k in path[:-1]:at=at[k]
                at[path[-1]]=value
                with self.assertRaises(ValueError):r.read_traces(data)

    def test_withdrawal_during_retry(self):
        self.events[2].update(allow=False,reason='denied')
        result=r.read_traces(self.events)
        self.assertEqual(result['granted_newer'],0)
        self.assertEqual(result['retries_observed'],1)

    def test_censored_trace(self):
        x=self.events[1]
        x['read32']['stage']='anchor_transport'
        x['read32']['gets'][-1]['ok']=False
        self.assertEqual(r.read_traces(self.events)['unavailable'],1)

    def test_journal_bracket(self):
        x=self.events[1]['read32']
        x.update(diagnostic(133_000_000,'verified'))
        x['stage']='journal_changed'
        log=r.read_traces(self.events)
        commit=dict(generation=202,pre=[133_000_003],post=[0,0,133_000_010])
        report=r.correlate(log,self.events,[commit],1,300_000_000)
        self.assertTrue(report['signed_diagnostics'][0]['controller_commits'][0]['strictly_between'])
        commit['post'][2]=134_000_000
        report=r.correlate(log,self.events,[commit],1,300_000_000)
        self.assertFalse(report['signed_diagnostics'][0]['controller_commits'][0]['strictly_between'])
        with self.assertRaisesRegex(ValueError,'journal_change_unexplained'):
            r.correlate(log,self.events,[],1,300_000_000)

class PrivateReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not WORK or not PIN:raise unittest.SkipTest('private capture not supplied')
        cls.d=WORK/(r.config.C08+'-run')

    def test_complete_replay(self):
        o=r.replay(WORK,PIN)
        self.assertEqual(o['attempt'],'C08')
        self.assertEqual(o['journal']['initial_generation'],197)
        self.assertEqual(o['transport']['total_attempts'],2560)
        self.assertEqual([x['attempt'] for x in o['lineage']],['C05','C06','C07','C08'])
        self.assertEqual(o['lineage'][2]['status'],'aborted-before-activation')

    def test_other_archive(self):
        with self.assertRaises(ValueError):r.p.archive(self.d,r.PIN06)

    def test_old_telemetry_not_relabelled(self):
        old=WORK/(r.config.C06+'-run')/'reassembled'/'capture'/'agent.jsonl'
        events=[r.p.rec.unpack(r.p.rec.b64(r.p.rec.unpack(k)['payload']))for k in old.read_bytes().splitlines()]
        with self.assertRaisesRegex(ValueError,'read32_missing'):r.read_traces(events)

if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--work',type=Path)
    a.add_argument('--manifest-sha')
    args=a.parse_args()
    WORK,PIN=args.work,args.manifest_sha.lower() if args.manifest_sha else None
    if bool(WORK)!=bool(PIN):a.error('supply work and manifest SHA together')
    unittest.main(argv=[sys.argv[0]])
