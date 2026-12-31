"""Software-only checks. Mutate in-memory copies, never the recorded receipts."""
from pathlib import Path
import copy
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay36 as audit


class LookupTests(unittest.TestCase):
    def setUp(self):
        path = audit.HERE.parent / 'revoke35/proof/trg32-rx-a131a.json.gz'
        self.r = audit.replay.read(path)
        self.a = self.r['activation']
        self.g = self.r['guard']
        self.g['journal'] = dict(self.a['gets'][0])
        self.g['lookups'] = [dict(self.g['journal'], step=name)
                             for name in ('pods', 'replicaset', 'deployment')]

    def test_lookup_overlap(self):
        audit.guard_fields(self.r)
        fields, detail = audit.lookups(self.r, 'concurrent')
        self.assertEqual(len(detail), 4)
        self.assertEqual(fields['lookup_peak'], 4)
        self.assertEqual(fields['lookup_overlap_ms'], detail[-1]['duration_ms'])

    def test_incomplete_or_unbounded(self):
        for change in (dict(before_ns=self.a['begin'] - 1), dict(after_ns=self.g['lo'] + 1),
                       dict(ok=False), dict(step='replicaset')):
            trial = copy.deepcopy(self.r)
            trial['guard']['lookups'][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit.lookups(trial, 'concurrent')

    def test_serial_fallback(self):
        del self.g['journal'], self.g['lookups']
        audit.guard_fields(self.r)
        self.assertEqual(audit.lookups(self.r, 'serial')[0]['lookup_path'], 'serial')
        with self.assertRaises(ValueError):
            audit.lookups(self.r, 'concurrent')
        self.a['hint'] = 0
        fields, detail = audit.lookups(self.r, 'concurrent')
        self.assertEqual((fields['lookup_path'], fields['lookup_peak'], detail), ('serial_fallback', None, []))

    def test_post_guard_retry_preserves_final_bracket(self):
        self.a['gets'][0]['before_ns'] = self.g['ns'] + 1
        self.a['gets'][0]['after_ns'] = self.g['ns'] + 2
        with self.assertRaises(ValueError):
            audit.guard_fields(self.r)
        self.r['closed_early'] = True
        original = copy.deepcopy(self.r)
        fields = audit.guard_fields(self.r)
        self.assertGreater(fields['guard_to_retry_ms'], 0)
        self.assertEqual(self.r, original)
        self.g['record_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            audit.guard_fields(self.r)

    def test_overlapping_retry(self):
        self.r['closed_early'] = True
        with self.assertRaises(ValueError):
            audit.guard_fields(self.r)


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.rows = []
        for worker in 'AB':
            for b in ('14', '15'):
                for i in ('1', '2'):
                    serial = (b == '14') == (i == '1')
                    self.rows.append(dict(run=f'trg32-rx-{worker.lower()}{b}{i}a',
                                          worker=worker, block=b, order=i,
                                          variant='serial' if serial else 'concurrent',
                                          image=audit.SERIAL if serial else 'sha256:' + 'b' * 64))
        self.slots = audit.plan(self.rows)

    def test_only_one_retry(self):
        doc = dict(self.rows[0], family='integrated', mode='watch', phase_ms=0, lead_ms=125, elf=audit.ELF)
        retry = dict(doc, run='trg32-rx-a141b', retry_of=doc['run'])
        self.assertEqual(audit.slot(retry, self.slots), self.rows[0])
        for change in ({'retry_of': None}, {'run': 'trg32-rx-a141c'}, {'retry_of': 'trg32-rx-b141a'},
                       {'image': self.rows[1]['image']}, {'lead_ms': 126}, {'phase_ms': 100}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit.slot(dict(retry, **change), self.slots)
        with self.assertRaises(ValueError):
            audit.derive([doc, retry], self.slots)

    def test_paired_difference(self):
        arms = [dict(x, verdict='INCONCLUSIVE', closed_early=False, lookup_path=x['variant'],
                     **dict.fromkeys(audit.METRICS, 10 if x['variant'] == 'serial' else 5))
                for x in self.rows[2:4]]
        with self.assertRaises(ValueError):
            audit.pair(arms[:1])
        self.assertEqual(audit.pair(arms)['concurrent_minus_serial_guard_hi_ms'], -5)
        arms[1]['closed_early'] = True
        for metric in audit.METRICS:
            self.assertIsNone(audit.pair(arms)['concurrent_minus_serial_' + metric])

    def test_invalid_plan(self):
        self.rows[0]['image'] = self.rows[1]['image']
        with self.assertRaises(ValueError):
            audit.plan(self.rows)


if __name__ == '__main__':
    unittest.main()
