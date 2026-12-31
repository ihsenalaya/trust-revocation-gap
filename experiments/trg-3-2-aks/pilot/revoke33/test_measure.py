"""Offline checker regressions. Historical captures stay read-only.

The auxiliary stream is deliberately synthetic in these tests. No combined
fixture is an experiment or written to the public evidence directory.
"""
import csv
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure
from measure import fast

BASE = HERE.parent/'revoke32'


def capture(suffix='a02', leak=False):
    proof = json.loads((BASE/'evidence'/('trg32-rv-'+suffix+'.json')).read_bytes())
    at = proof['tcp']['client'][0]['at']
    hi = proof['activation']['hi']
    end = at+fast.N*fast.STEP+fast.TAIL
    roles = {r[0]:r for r in measure.ROLES}
    for j,f in enumerate(fast.PAIRS):
        n = fast.N if f=='cw' or leak else (hi-at+fast.STEP-1)//fast.STEP
        for d,length in [('tx',fast.N),('rx',n)]:
            role = roles[f[int(d=='rx')]]
            log = proof['tcp'][role]
            for i in range(0,length,40):
                rows = []
                for k in range(i,min(i+40,length)):
                    sender = [1000,2000,3000,6000 if k<n else None]
                    rows.append(sender if d=='tx' else [2000,4000,5000])
                log.insert(-1,dict(k='fast',f=f,d=d,p=1000+j,c=at-1,end=end,
                                   error=None,i=i,n=length,v=rows))
    return proof


class Measurement(unittest.TestCase):
    def setUp(self):
        self.p = capture()

    def test_primary_unchanged(self):
        with (BASE/'runs.csv').open() as source:
            for ref in csv.DictReader(source):
                got = measure.verify(capture(ref['run'][-3:]))
                self.assertEqual(got['verdict'],'PASS')
                self.assertEqual(got['fast_witness_ok'],350)
                for k,v in ref.items():
                    self.assertEqual('' if got[k] is None else str(got[k]),v,k)

    def test_auxiliary_exposure_kept(self):
        row = measure.verify(capture(leak=True))
        self.assertEqual(row['verdict'],'FAIL')
        self.assertEqual(row['tcp_evidence'],'PASS')
        self.assertEqual(row['fast_evidence'],'FAIL')
        self.assertGreater(row['fast_post_T2_rx'],0)
        self.assertIsNone(row['fast_stable_start_ms'])

    def test_phase_boundary(self):
        a = self.p['activation']
        # A straddling send still belongs to the trial, not to strict post-T2.
        start = next(x['s'] for x in self.p['tcp']['client']
                     if x.get('f')=='ct_keep' and x['k']=='tx' and x['status']=='timeout')
        shift = start-a['hi']
        for k in ('hi','ns'):
            a[k] += shift
        for x in self.p['counts'][:-1]:
            x['ns']+=shift
            x['lo']+=shift
        result = measure.verify(self.p)
        self.assertGreater(result['post_T2_overlap_n'],0)
        self.assertEqual(result['post_T2_n']+result['post_T2_overlap_n'],60)

    def test_watch_periodic_fallback(self):
        self.p['activation']['hint']=0
        row = measure.verify(self.p)
        self.assertEqual(row['trigger'],'poll')
        self.assertIsNone(row['hint_ms'])

    def test_ongoing_read(self):
        self.p['activation'].update(hint=0,begin=self.p['T0_ns']-10000)
        self.assertLess(measure.verify(self.p)['read_start_ms'],0)

    def test_counter_rollback(self):
        self.p['counts'][-1]['counts'][0]['Pass']-=1
        with self.assertRaises(ValueError):
            measure.verify(self.p)

    def test_pass_after(self):
        self.p['counts'][-1]['counts'][1]['Pass']+=1
        row = measure.verify(self.p)
        self.assertEqual(row['verdict'],'FAIL')
        self.assertEqual(row['egress_pass_after'],1)

    def test_pass_during_update(self):
        self.p['activation']['before'][0]['Pass']-=1
        row = measure.verify(self.p)
        self.assertEqual(row['kernel_evidence'],'INCONCLUSIVE')
        self.assertEqual(row['ingress_pass_boundary'],1)

    def test_no_drop_not_zero_time(self):
        for x in self.p['counts']:
            x['counts'][0].update(Drops=0,Payload=0,Other=0,Syn=0)
        row = measure.verify(self.p)
        self.assertEqual(row['kernel_evidence'],'INCONCLUSIVE')
        self.assertIsNone(row['first_ingress_drop_seen_ms'])
        self.assertEqual(row['delay_goal'],'INCONCLUSIVE')

    def test_bad_clock(self):
        self.p['offset_range_ns']=5_000_001
        with self.assertRaises(ValueError):
            measure.verify(self.p)

    def test_no_end(self):
        self.p['counts'].pop()
        with self.assertRaises(ValueError):
            measure.verify(self.p)

    def test_no_echo_sensor(self):
        self.p['tcp']['target'].pop(-2)
        with self.assertRaises(ValueError):
            measure.verify(self.p)


class Pairing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.arms = [measure.verify(capture(run)) for run in ('a01','a02')]

    def rows(self, n=1):
        return [dict(a,block=b,worker=w,run=w+str(b)+a['run']) for b in range(1,n+1)
                for w in ('A','B') for a in self.arms]

    def test_partial(self):
        pairs = measure.paired(self.rows())
        rows = measure.summary(pairs)
        val = next(x for x in rows if x['worker']=='ALL' and x['metric']=='T2_hi_ms')
        self.assertEqual(val['median'],round(self.arms[1]['T2_hi_ms']-self.arms[0]['T2_hi_ms'],6))
        self.assertEqual(val['n_pairs'],2)
        self.assertIsNone(val['ci95_hi'])

    def test_missing_endpoint(self):
        rows = self.rows()
        rows[1]['T4_onset_ms']=None
        pair = measure.paired(rows)[0]
        self.assertIsNone(pair['watch_minus_periodic_T4_onset_ms'])

    def test_reject_incomplete(self):
        with self.assertRaises(ValueError):
            measure.paired(self.rows()[1:])

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            measure.paired(self.rows()+self.rows())

    def test_different_phase(self):
        rows = self.rows()
        rows[0]['phase_ms']=20
        with self.assertRaises(ValueError):
            measure.paired(rows)

    def test_bootstrap(self):
        pairs = measure.paired(self.rows(10))
        for p in pairs:
            p['watch_minus_periodic_T2_hi_ms'] = 1 if p['worker']=='A' else 3
        rows = measure.summary(pairs)
        vals = [x for x in rows if x['metric']=='T2_hi_ms']
        self.assertEqual([x['n_pairs'] for x in vals], [10,10,20])
        for r,v in zip(vals,[1,3,2]):
            self.assertEqual((r['median'],r['ci95_lo'],r['ci95_hi']),(v,v,v))


if __name__ == '__main__':
    unittest.main()
