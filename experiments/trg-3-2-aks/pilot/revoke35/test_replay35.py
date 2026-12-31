"""In-memory checks only. No acquisition and no exported measurements."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay35 as audit


class GuardCheck(unittest.TestCase):
    def setUp(self):
        path = audit.HERE.parent / 'revoke33/proof/trg32-rx-a000a.json.gz'
        self.r = audit.replay.read(path)
        a = self.r['activation']
        at = a['gets'][0]['after_ns']
        # A local schema fixture, not evidence from a real guard.
        self.r['guard'] = dict(run=self.r['run'], lo=at + 1, hi=at + 2, ns=at + 3,
                               g=a['g'], old_g=a['g'] - 1, record_sha256=a['record_sha256'],
                               signed_verified=True, before=copy.deepcopy(a['before']),
                               after=copy.deepcopy(a['before']))

    def test_barriers(self):
        audit.guard_fields(self.r)
        g = self.r['guard']
        for k, v in [('lo', g['lo'] - 2), ('hi', g['ns'] + 10), ('ns', g['ns'] + 10**9)]:
            with self.subTest(field=k), self.assertRaises(ValueError):
                audit.guard_fields(dict(self.r, guard=dict(g, **{k: v})))

    def test_binding(self):
        for k, v in [('g', 1), ('old_g', 1), ('run', 'other'), ('record_sha256', 'e' * 64),
                     ('signed_verified', False), ('signed_verified', 1)]:
            with self.subTest(field=k), self.assertRaises(ValueError):
                audit.guard_fields(dict(self.r, guard=dict(self.r['guard'], **{k: v})))

    def test_counter_rollback(self):
        self.r['guard']['after'][1]['Pass'] -= 1
        with self.assertRaises(ValueError):
            audit.guard_fields(self.r)

    def test_distinct_cuts(self):
        original = copy.deepcopy(self.r)
        final = audit.measure.verify(self.r)
        extra, flows, limits = audit.guard_effects(self.r)
        self.assertEqual(self.r, original)
        self.assertEqual(len(flows), 11)
        self.assertEqual(len(limits), 6)
        self.assertEqual(extra['post_T0_ok'], final['post_T0_ok'])
        self.assertGreater(extra['post_guard_rx'], final['post_T2_rx'])
        self.assertEqual(extra['guard_tcp_evidence'], 'FAIL')
        self.assertEqual(final['tcp_evidence'], 'PASS')
        self.assertTrue(all(x['guard_strict_n'] >= x['guard_n'] >= x['T2_n'] for x in flows))

    def test_same_cut(self):
        final = audit.measure.verify(self.r)
        self.r['guard'] = self.r['activation']
        other, _, _ = audit.guard_effects(self.r)
        for k in ('n', 'ok', 'rx'):
            self.assertEqual(other['post_guard_' + k], final['post_T2_' + k])
            self.assertEqual(other['fast_post_guard_' + k], final['fast_post_T2_' + k])
        self.assertEqual(other['guard_stable_confirm_ms'], final['T4_confirmation_ms'])
        self.assertEqual(other['guard_fast_stable_confirm_ms'], final['fast_stable_confirm_ms'])


if __name__ == '__main__':
    unittest.main()
