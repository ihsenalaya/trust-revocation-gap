from __future__ import annotations

import gzip
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import p14 as p, p14_live as live, p14_panel as panel


def entry(i=1, profile="grace0", pilot=False, long=False):
    a, b = {"grace0": (1, 2), "sigterm": (4, 5), "default": (29, 32)}[profile]
    outcomes = {k: [a * p.SECOND, b * p.SECOND] for k in panel.METRICS}
    return dict(block=i, attempt=f"{i}-{profile}", profile=profile, pilot=pilot, long=long,
                status="failed" if profile == "default" else "ok", complete=True,
                global_contrasts_ns=outcomes, contrasts_ns=outcomes,
                validation=dict(matched=True, observation_cost={}), reappearances=[],
                observers=dict(reappeared=profile == "default", replacement_uids=["1"] if profile == "default" else []))


class Aggregate(unittest.TestCase):
    def test_empty(self):
        report = panel.panel([])
        self.assertEqual(report["n_blocks"], 0)
        self.assertIsNone(report["shared"]["metrics"]["linux_stop_minus_t0"]["median_s"])

    def test_partial(self):
        report = panel.panel([entry(), entry(2), entry(3, pilot=True), entry(4, long=True)], draws=100)
        self.assertEqual(report["n_blocks"], 2)
        self.assertEqual(report["complete_blocks"], 0)
        self.assertEqual(report["shared"]["n"], 2)
        self.assertEqual(report["long"]["n"], 1)
        self.assertEqual(len(report["omitted"]), 1)
        self.assertEqual(report["paired"]["api_first_minus_t0"]["n"], 0)

    def test_profiles_and_censoring(self):
        rows = [entry(i, profile) for profile in p.PROFILES for i in (1, 2)]
        rows[0]["global_contrasts_ns"]["api_confirmed_minus_t0"] = None
        report = panel.panel(rows, draws=100)
        self.assertEqual(report["complete_blocks"], 2)
        self.assertEqual(report["paired"]["api_first_minus_t0"]["median_s"], [-4, -2])
        self.assertEqual(report["shared"]["status"]["failed"], 2)
        self.assertEqual(report["profiles"]["default"]["new_uid_trials"], 2)
        rate = report["shared"]["metrics"]["api_confirmed_minus_t0"]["rates"]["10"]
        self.assertEqual(rate["n"], 6)
        self.assertEqual(rate["missing"], 1)
        self.assertEqual(rate["certain"], 4)
        self.assertEqual(rate["rate"], [4/6, 5/6])

    def test_bootstrap(self):
        self.assertEqual(panel.bootstrap([[[1, 2]], [[1, 2]]], draws=100), [1, 2])
        self.assertEqual(panel.wilson(0, 10)[0], 0)
        self.assertEqual(panel.wilson(10, 10)[1], 1)


class Replay(unittest.TestCase):
    def test_compression_verification(self):
        from src import p14_trial, p14_replay
        parent = Path(__file__).resolve().parents[1] / "synthetic"
        with tempfile.TemporaryDirectory(dir=parent, prefix="p14-compress-") as directory:
            rd = Path(directory) / "raw/attempt"
            rd.mkdir(parents=True)
            source = rd / "raw.jsonl"
            text = "".join(json.dumps(dict(seq=i + 1, data="." * 5000)) + "\n" for i in range(25))
            source.write_text(text, encoding="utf-8")
            initial = list(p14_replay.events(source))
            with patch.object(live, "ROOT", Path(directory)):
                p14_trial.compress_journal(rd)
            self.assertFalse(source.exists())
            self.assertEqual(initial, list(p14_replay.events(source)))
            with gzip.open(rd / "raw.jsonl.gz", "ab") as f:
                f.write(b'{}\n')
            with self.assertRaises(ValueError):
                list(p14_replay.events(source))

    def test_profiles(self):
        from src import p14_trial as trial
        for profile in p.PROFILES:
            cfg, dep, ata = trial.manifests("trg-example", profile, 2, False, "example")
            spec = dep["spec"]["template"]["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertEqual(spec.get("terminationGracePeriodSeconds", 30), p.PROFILES[profile][0])
            self.assertEqual(spec["containers"][0]["command"], p.PROFILES[profile][1])
            self.assertEqual(spec["nodeSelector"]["kubernetes.io/hostname"], trial.NODES[1])
            self.assertEqual(ata["spec"]["artifactRef"], spec["containers"][0]["image"])
            self.assertEqual(ata["spec"]["enforcementPolicy"]["onRevoked"], "evict")

    def test_clock_uncertainty(self):
        from src import p14_replay as replay
        with self.assertRaises(ValueError):
            replay.clock_bounds([], {"host": "m", "boot": "b"})


if __name__ == "__main__":
    unittest.main()

