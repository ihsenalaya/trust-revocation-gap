"""Tests RQ4 hors ligne. Les tests de données s'activent avec RQ4_HIST et RQ4_NEW."""
import csv
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import synthese as rq


def fixture(i):
    d = rq.schedule()[i]
    p = rq.Pair(rq.HIST if i < 28 else rq.NEW, f"X{i}", d, "paired")
    for s in rq.STRATS:
        a = p.arms[s] = rq.Arm()
        a.windows = {"nominal": (144, 72*rq.NS), "between": (144, 72*rq.NS+1000)}
        a.increments = 144
        a.times = d[3].copy()
        a.gets = {c: 48 for c in rq.CLASSES}
        for k in rq.SLOTS:
            a.events[k] = rq.event(3, 5) if s == rq.U else rq.event(1, 2)
            a.checks[k] = (5, 0, 0, 3, False)
    return p


class ScientificTests(unittest.TestCase):
    def test_population(self):
        plan = rq.schedule()
        self.assertEqual(len(set(x[0] for x in plan)), 60)
        self.assertEqual(plan[28][0], "p5v3-120-05")
        self.assertEqual(sum(p[1] == 120 for p in plan[:28]), 15)
        self.assertEqual(sum(p[1] == 180 for p in plan[28:]), 17)

    def test_borrowed_schedule(self):
        p = fixture(28)
        a = p.arms[rq.U]
        rq.check_arm(p, rq.U, a)
        a.times = fixture(0).design[3]
        with self.assertRaises(ValueError):
            rq.check_arm(p, rq.U, a)

    def test_window_nominal_immutable(self):
        ps = [fixture(i) for i in range(60) if rq.schedule()[i][1] == 120]
        def rates(w="nominal"):
            return rq.costs(rq.TOTAL, 120, ps, w)
        self.assertTrue(rates()["strict_nominal_pass"])
        a = ps[0].arms[rq.U]
        a.windows["nominal"] = 142, 72*rq.NS
        a.windows["between"] = 143, 72*rq.NS+6_000_000
        a.increments = 143
        self.assertTrue(rates()["aggregate_within_2pct"])
        self.assertFalse(rates()["strict_nominal_pass"])
        self.assertEqual(rates()["unreconciled_pairs"], 1)
        self.assertEqual(rates("between")["unreconciled_pairs"], 0)
        self.assertIsNone(rates("between")["strict_nominal_pass"])
        self.assertAlmostEqual(rates("between")["uniform_cpm"], (29*144+143)*60*rq.NS /
                               (29*(72*rq.NS+1000)+72*rq.NS+6_000_000))

    def test_aggregate_threshold_not_pair(self):
        ps = [fixture(i) for i in range(60) if rq.schedule()[i][1] == 120]
        def more_cost(p):
            a = p.arms[rq.A]
            a.windows["nominal"] = 150, 72*rq.NS
            a.increments = 150
        def observed():
            return rq.costs(rq.TOTAL, 120, ps, "nominal")
        more_cost(ps[0])
        self.assertEqual(observed()["individual_over_2pct"], 1)
        self.assertTrue(observed()["strict_nominal_pass"])
        self.assertEqual(rq.gap(99, 101), .02)
        ps[1].status = "one_arm"
        ps[1].arms.pop(rq.A)
        self.assertFalse(observed()["strict_nominal_pass"])
        self.assertEqual(observed()["other_arms"], 1)
        ps[1] = fixture(0)
        for p in ps:
            more_cost(p)
        self.assertFalse(observed()["strict_nominal_pass"])

    def test_censoring_and_ambiguity(self):
        self.assertEqual(rq.event(4, 5)[1][0], "yes")
        self.assertEqual(rq.event(5, 5.1)[1][0], "unknown")
        self.assertEqual(rq.event(5.1, 6)[1][0], "no")
        self.assertEqual(rq.event(29, 34)[0], (29, 30))
        self.assertEqual(rq.event(None, None), ((30, 30), ("no",)*4, True, False))
        p = fixture(1)
        p.arms[rq.U].events["high-1"] = rq.event(None, None)
        r = rq.classes(rq.HIST, p.budget, [p], "High", rq.U)
        self.assertEqual((r["n"], r["censored"], r["yes_30s"]), (4, 1, 3))

    def test_disjoint_excludes_both_and_keeps_equal_pair_weight(self):
        p, q = fixture(0), fixture(1)
        p.arms[rq.U].events["high-1"] = rq.event(8, 8, True)
        q.arms[rq.A].events["high-4"] = rq.event(11, 12)
        full = rq.contrasts(p, "High", False)
        cut = rq.contrasts(p, "High", True)
        self.assertEqual((full["slots"], cut["slots"]), (4, 3))
        self.assertEqual((cut["latency_s_low"], cut["latency_s_high"]), (-4, -1))
        other = rq.contrasts(q, "High", True)
        r = rq.effects(rq.HIST, [cut, other])
        self.assertEqual(r["slots"], 7)
        self.assertEqual(r["latency_s_low"], (-4 + other["latency_s_low"])/2)
        self.assertIsNone(r["latency_s_ci95_low"])

    def test_stratified_blocks(self):
        x = [0]*8+[1]*4
        self.assertEqual(rq.ci(120, (8, 4), x, x), (1/3, 1/3))
        low, high = rq.ci(120, (12,), x, x)
        self.assertLess(low, 1/3)
        self.assertGreater(high, 1/3)

    def test_destination_must_be_new(self):
        with self.assertRaises(ValueError):
            rq.run(None, None, Path(__file__).parent)


@unittest.skipUnless(os.getenv("RQ4_HIST") and os.getenv("RQ4_NEW"), "exports non renseignés")
class ExportTests(unittest.TestCase):
    old = Path(os.getenv("RQ4_HIST", "."))
    new = Path(os.getenv("RQ4_NEW", "."))

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
            dest = Path(tmp)/"synth"
            rq.run(self.old, self.new, dest)
            self.assertEqual(len(list(dest.glob("*.csv"))), 5)
            self.assertNotIn(str(self.old.resolve()), (dest/"RQ4.md").read_text())
            with (dest/"rq4-costs.csv").open(newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))
            self.assertEqual(len(rows), 16)
            x = next(r for r in rows if r["stratum"] == rq.TOTAL and r["budget_cpm"] == "120"
                     and r["window"] == "nominal")
            self.assertEqual(x["strict_nominal_pass"], "False")
            self.assertGreaterEqual(int(x["unreconciled_pairs"]), 1)

    def test_corrupted_bound(self):
        read = rq.read
        def changed(folder, name, size=None):
            rows = read(folder, name, size)
            if name == "audit":
                rows[0]["api_s"] = "[0,0]"
            return rows
        with patch.object(rq, "read", changed), self.assertRaises(ValueError):
            rq.historical(self.old, rq.schedule())

    def test_incomplete_design(self):
        read = rq.read
        def changed(folder, name, size=None):
            rows = read(folder, name, size)
            return rows[:-1] if name == "pairs" else rows
        with patch.object(rq, "read", changed), self.assertRaises(ValueError):
            rq.continuation(self.new, rq.schedule())


if __name__ == "__main__":
    unittest.main()
