"""Synthetic reconstruction checks only. No cluster or kernel evidence."""
import json
from pathlib import Path
import tempfile
import unittest

import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fast


class Replay(unittest.TestCase):
    at = 100_000_000_000
    t0 = at + 2_000_000_000
    t2 = t0 + 101_000_000

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.logs = {}
        self.parts = {}
        self.stop = self.at + fast.N * fast.STEP + fast.TAIL
        for role in ('client', 'target', 'witness'):
            self.logs[role[0]] = [
                dict(k='start', role=role, run='unit', at=self.at, ns=self.at-500_000_000),
                dict(k='end', role=role, errors=0, ns=self.stop+2000)]
        self.create()

    def create(self, delivered=106, cw=350):
        for log in self.logs.values():
            del log[1:-1]
        for j,f in enumerate(fast.PAIRS):
            n = cw if f=='cw' else delivered
            for d, length in [('tx',fast.N), ('rx',n)]:
                rows = []
                for i in range(length):
                    tx = [1000,2000,3000,6000 if i<n else None]
                    rows.append(tx if d=='tx' else [2000,4000,5000])
                for i in range(0,length,40):
                    part = dict(k='fast', f=f, d=d, p=40000+j, c=self.at-200_000_000,
                                end=self.stop, error=None, i=i, n=length, v=rows[i:i+40])
                    self.parts[f,d,i] = part
                    self.logs[f[int(d=='rx')]].insert(-1,part)

    def verify(self):
        for events in self.logs.values():
            file = self.directory / (events[0]['role']+'.log')
            file.write_text(''.join(json.dumps(x)+'\n' for x in events))
        return fast.verify(self.directory, self.t0, self.t2)

    def test_silence_is_not_attribution(self):
        d = self.verify()
        first = self.at+106*fast.STEP+1000
        self.assertEqual(d['verdict'],'PASS')
        self.assertEqual(d['attribution'],'not_established_by_tcp')
        self.assertEqual(d['first_missing_ns'],first+fast.DEADLINE)
        self.assertEqual(d['stable_start_ns'],first)
        self.assertEqual(d['stable_confirm_ns'],first+4*fast.STEP+fast.DEADLINE)
        self.assertEqual(d['target']['post_T2_no_delivery'],488)
        self.assertEqual(d['witness']['ok'],350)

    def test_unfiltered(self):
        self.create(350)
        d = self.verify()
        self.assertEqual(d['verdict'],'FAIL')
        self.assertIsNone(d['first_missing_ns'])
        self.assertEqual(d['target']['post_T2_rx'],488)

    def test_after_activation_delivery_without_reply(self):
        self.create(107)
        for f in ('ct','tw'):
            self.parts[f,'tx',80]['v'][26][3]=None
        d = self.verify()
        self.assertEqual(d['target']['post_T2_rx'],2)
        self.assertEqual(d['target']['post_T2_ok'],0)
        self.assertEqual(d['verdict'],'FAIL')

    def test_witness_interruption(self):
        self.create(cw=349)
        self.assertIn('cw:witness_interruption', self.verify()['anomalies'])

    def test_loss_before_withdrawal(self):
        self.create(60)
        self.assertEqual(self.verify()['verdict'],'INCONCLUSIVE')

    def test_short_final_window(self):
        self.t2 = self.at+346*fast.STEP
        self.assertEqual(self.verify()['verdict'],'INCONCLUSIVE')

    def test_lost_chunk(self):
        self.logs['c'].remove(self.parts['ct','tx',80])
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_last_chunk_without_reply(self):
        for i in range(80,106):
            self.parts['ct','tx',80]['v'][i-80][3]=None
        self.logs['t'].remove(self.parts['ct','rx',80])
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_chunk(self):
        self.logs['c'].insert(-1,self.parts['ct','tx',320])
        with self.assertRaises(ValueError):
            self.verify()

    def test_bad_socket(self):
        self.parts['ct','tx',80]['error']='ConnectionResetError'
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_port(self):
        self.parts['ct','rx',0]['p']+=1
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_receiver_trace(self):
        self.parts['tw','rx',80]['v'].pop()
        with self.assertRaises(ValueError):
            self.verify()

    def test_timeout_not_reclassified(self):
        self.parts['cw','tx',320]['v'][-1][3]=1000+fast.DEADLINE
        d = self.verify()
        self.assertEqual(d['witness']['late'],1)
        self.assertEqual(d['verdict'],'FAIL')

    def test_send_slot_overrun(self):
        self.parts['tw','tx',320]['v'][-1][2]=fast.STEP
        d = self.verify()
        self.assertEqual(d['verdict'],'INCONCLUSIVE')
        self.assertEqual(d['target']['schedule_misses'],1)


if __name__ == '__main__':
    unittest.main()
