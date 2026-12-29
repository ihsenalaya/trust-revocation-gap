"""Tests sur données synthétiques, plus contrôle optionnel du CSV publiable."""
import os
from pathlib import Path
import unittest

import put


class UnitTests(unittest.TestCase):
    def test_edge(self):
        self.assertFalse(put.separated((1,2), (2,3)))
        self.assertTrue(put.separated((4,5), (2,3)))

    def test_disjoint_not_replaced(self):
        pair = dict(pair="H001", stratum=put.H, budget_cpm=120)
        x = put.record(pair, put.U, "high-1", (1,9), (12,13), None, 7, 3, 1, 0)
        self.assertTrue(x["utc_disjoint"])
        self.assertEqual(x["utc_minus_api_upper_ns"], 3)
        self.assertIsNone(x["put_mono_low_ns"])
        self.assertEqual(x["api_high_ns"], 9)

    def test_clock_identity(self):
        with self.assertRaises(ValueError):
            put.record(dict(pair="P001", stratum=put.N, budget_cpm=120), put.A, "low-1",
                       (1,9), (12,13), (2,6), 7, 3, 2, 0)

    def test_interval_ranks(self):
        self.assertEqual(put.score((0,2)), "indeterminate")
        self.assertEqual(put.score((-1,0)), "indeterminate")
        self.assertEqual(put.score((1,2)), put.U)
        self.assertEqual(put.score((-3,-2)), put.A)

    def test_absence_of_small_sample_ci(self):
        self.assertEqual(put.bootstrap([(1,2)], 120), (None, None))
        self.assertEqual(put.bootstrap([(1,2)]*10, 120), (1,2))

    def test_no_conflation_when_ambiguous(self):
        with self.assertRaises(ValueError):
            put.alone([1, 2])


@unittest.skipUnless(os.getenv("PUT_EVENTS"), "Table publique facultative")
class PublicTable(unittest.TestCase):
    def test_integrity(self):
        source = put.rows(Path(os.environ["PUT_EVENTS"]))
        obs = put.validate(source)
        self.assertEqual(len(obs), 1488)
        self.assertEqual(sum(r["utc_disjoint"] for r in obs), 7)
        self.assertEqual(sum(bool(r["mono_disjoint"]) for r in obs), 0)
        for key, forged in (("slot", "unknown"), ("offset_change_ns", "-90"), ("strategy", "bad")):
            with self.assertRaises(ValueError):
                put.validate([dict(source[0], **{key:forged})]+source[1:])
        with self.assertRaises(ValueError):
            put.validate(source[:-1])


if __name__ == "__main__":
    unittest.main()
