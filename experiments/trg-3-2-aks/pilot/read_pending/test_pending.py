"""Offline-only checks. No cluster I/O and no result files."""
import argparse
import copy
from pathlib import Path
import sys
import unittest

WORK=None

sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay as p
from episodes import pending, traffic
from cryptography.exceptions import InvalidSignature

def event(g,t,held,grant=False,update=True):
    return dict(pending=held,allow=grant,updated=update,generation=g,utc_ns=t,
                mono_lo_ns=t-1,mono_hi_ns=t+1,active_lo_ns=t-4,active_hi_ns=t-2,
                proof_sha256='same',record_sha256='same',expires_at_ns=12_000_000_000,
                deadline_boot_ns=11_999_000_000,expired=False,
                **{k:0 for k in p.rec.COUNTERS})


class EpisodeTests(unittest.TestCase):
    def setUp(self):
        self.rows=[event(4,100_000_000,False,True),event(5,200_000_000,True),
                   event(5,230_000_000,True,update=False),event(5,370_000_000,False,True)]

    def measure(self,rows):
        journal={g:(None,None,{'state':'TRUSTED'}) for g in (4,5,6)}
        return pending(rows,journal,1,1_000_000_000,750_000_000,[],p.old)

    def test_multiple_readings(self):
        report=self.measure(self.rows)
        self.assertEqual(report['observed'],1)
        row,=report['episodes']
        self.assertEqual(row['signed_pending_samples'],2)
        self.assertEqual(row['close_duration_ns'],[169999998,170000002])
        self.assertEqual(len(row['operations']),8)

    def test_no_pending(self):
        self.assertEqual(self.measure(self.rows[:1])['status'],'none_observed')

    def test_not_reopened(self):
        row,=self.measure(self.rows[:-1])['episodes']
        self.assertEqual(row['end'],'right_censored')
        self.assertIsNone(row['close_duration_ns'])
        self.rows[-1]['generation']=6
        row,=self.measure(self.rows)['episodes']
        self.assertEqual(row['end'],'superseded')
        self.assertIsNone(row['close_duration_ns'])

    def test_same_proof_required(self):
        for k,v in [('proof_sha256','altered'),('record_sha256','other'),
                    ('deadline_boot_ns',11_999_000_001),('updated',False),('expired',True)]:
            with self.subTest(key=k):
                rows=copy.deepcopy(self.rows)
                rows[-1][k]=v
                with self.assertRaises(ValueError):
                    self.measure(rows)

    def test_pending_never_grants(self):
        self.rows[1]['allow']=True
        with self.assertRaises(ValueError):
            self.measure(self.rows)

    def test_clock_edges(self):
        samples=[dict(attempt_ns=t,result_ns=t+1,reply_ns=t+1,received_ns=t+1,
                      connected_ns=None,sent_ns=t,stage='response',outcome='ok') for t in (15,16,23,24)]
        self.assertEqual(traffic(samples,10,30,5)['ok'],2)

    def test_certificate_identity(self):
        with self.assertRaisesRegex(ValueError,'pending_unobserved_start'):
            rows=self.rows[:]
            rows[1]['updated']=False
            self.measure(rows)

    def test_counter_reset(self):
        self.rows[1][next(iter(p.rec.COUNTERS))]=1
        with self.assertRaisesRegex(ValueError,'counter_reset'):
            self.measure(self.rows)

    def test_two_generations(self):
        self.rows.extend([event(6,410_000_000,True),event(6,690_000_000,False,True)])
        self.assertEqual(self.measure(self.rows)['observed'],2)


class HistoricTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not WORK:
            raise unittest.SkipTest('private C05 corpus not supplied')
        cls.d=WORK/(p.run(5)+'-run')
        cls.cap=cls.d/'reassembled/capture'
        cls.inv=p.read(cls.cap/'inventory.json')
        cls.conf=p.read(cls.cap/'settings.json')
        cls.public=p.read(cls.cap/'journal.json')

    def test_complete_replay_and_snapshot(self):
        a=p.replay(WORK,5,p.old.PIN)
        self.assertTrue(a['matched_historical_reader'])
        self.assertEqual(a['journal']['final_generation'],162)
        self.assertEqual(a['pending_renewals']['in_probe_window'],1)
        deps,_=p.snapshot(5,self.d,p.ARCHIVE05,p.SNAP05,p.INV05)
        self.assertEqual(len(deps),7)

    def test_manifest(self):
        with self.assertRaises(ValueError):
            p.archive(self.d,'0'*64)

    def test_rejected_signature(self):
        cert=dict(uid=self.public['metadata']['uid'],rv=self.public['metadata']['resourceVersion'],
                  data=copy.deepcopy(self.public['data']))
        cert['data']['record']+=' '
        with self.assertRaises(InvalidSignature):
            p.r.verify(cert,self.conf,self.inv)

    def test_non_contiguous(self):
        records=list(p.old.read_commits(self.cap/'controller.jsonl'))
        prefix=p.read(self.d/'prefix.json')
        for modified in (records[1:],records[:1]+records,records[:-1],records[::-1]):
            with self.assertRaises(ValueError):
                p.chain(self.conf,self.inv,prefix,modified,self.public)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--work',type=Path)
    WORK=parser.parse_args().work
    unittest.main(argv=[sys.argv[0]])
