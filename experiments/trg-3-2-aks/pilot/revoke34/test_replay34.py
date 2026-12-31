"""Recheck immutable local traces and mutate copies only for negative tests."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay34 as audit


class Reading(unittest.TestCase):
    def setUp(self):
        self.r = audit.replay.read(audit.HERE.parent / 'revoke33/proof/trg32-rx-a000a.json.gz')
        self.a = self.r['activation']
        self.g = self.a['gets']

    def test_existing_serial_trace(self):
        row, events = audit.timing(self.r, 'serial')
        self.assertEqual(len(events), 7)
        self.assertEqual(row['peak_get'], 1)
        self.assertEqual(row['overlap_ms'], 0)
        self.assertEqual(row['read_ms'], 100.82237)

    def test_overlap_without_double_count(self):
        # Three requests overlap simultaneously. Count that interval once.
        self.assertEqual(audit.concurrency([(1, 21), (11, 51), (16, 41), (51, 61)]), (3, .000030))
        self.g[1]['before_ns'] = self.g[2]['before_ns'] = self.g[3]['before_ns'] = self.g[1]['before_ns']
        row, _ = audit.timing(self.r, 'parallel')
        self.assertEqual(row['peak_get'], 3)
        with self.assertRaises(ValueError):
            audit.timing(self.r, 'serial')

    def test_impossible_or_incomplete_reads(self):
        original = copy.deepcopy(self.g)
        for i, key, value in [(0, 'after_ns', self.g[2]['before_ns']),
                              (4, 'before_ns', self.g[3]['after_ns'] - 1),
                              (5, 'after_ns', self.g[6]['before_ns'] + 1),
                              (6, 'after_ns', self.a['t1'] - 1),
                              (6, 'after_ns', self.a['hi'] + 1),
                              (1, 'ok', False), (2, 'step', 'anchor'), (2, 'before_ns', -1)]:
            with self.subTest(i=i, key=key), self.assertRaises(ValueError):
                self.a['gets'] = copy.deepcopy(original)
                self.a['gets'][i][key] = value
                audit.timing(self.r, 'parallel')
        self.a['gets'] = original[:-1]
        with self.assertRaises(ValueError):
            audit.timing(self.r, 'parallel')


class Matched(unittest.TestCase):
    def setUp(self):
        self.rows = []
        for worker in 'AB':
            for b in (1, 2):
                for i in (1, 2):
                    serial = i == b
                    self.rows.append(dict(run=f'trg32-rx-{worker.lower()}1{b}{i}a',
                                          worker=worker, block=str(b), order=str(i),
                                          variant='serial' if serial else 'parallel',
                                          image=audit.SERIAL if serial else 'sha256:' + 'b' * 64))
        self.slots = audit.plan(self.rows)

    def test_scope_and_retry(self):
        doc = dict(self.rows[0], family='integrated', mode='watch', phase_ms=0, lead_ms=125, elf=audit.ELF)
        retry = dict(doc, run='trg32-rx-a111b', retry_of=doc['run'])
        self.assertEqual(audit.slot(retry, self.slots), self.rows[0])
        for change in ({'retry_of': None}, {'retry_of': 'trg32-rx-b111a'},
                       {'image': self.rows[1]['image']}, {'lead_ms': 126}, {'phase_ms': 100}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit.slot(dict(retry, **change), self.slots)
        with self.assertRaises(ValueError):
            audit.derive([doc, retry], self.slots)

    def test_plan_and_pair(self):
        with self.assertRaises(ValueError):
            audit.plan(self.rows + self.rows[:1])
        arms = [dict(x, verdict='INCONCLUSIVE', closed_early=False,
                     **dict.fromkeys(audit.METRICS, 10 if x['variant'] == 'serial' else 5))
                for x in self.rows[2:4]]
        with self.assertRaises(ValueError):
            audit.pair(arms[:1])
        self.assertEqual(audit.pair(arms)['parallel_minus_serial_read_ms'], -5)
        arms[1]['closed_early'] = True
        self.assertIsNone(audit.pair(arms)['parallel_minus_serial_read_ms'])


if __name__ == '__main__':
    unittest.main()
