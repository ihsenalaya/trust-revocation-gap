"""All records here are synthetic, except for the local original-source HTTP exchanges."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.parse
import urllib.request
from src import p5, p5_source, p5_live, p5_replay

BASE = Path(__file__).resolve().parents[1]
DEMO = "example.invalid/control@sha256:" + "f" * 64


def local_source_check(attempt):
    with p5_source.make_server("synthetic", p5_source.ROOT.name, attempt) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=.05))
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            subject = urllib.parse.quote(DEMO, safe="")
            http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            serial = iter(range(1,8))
            def fetch(method, route):
                request = urllib.request.Request(url + route, method=method, headers={
                    "X-TRG-Request-ID": f"example-{next(serial)}",
                    "X-Ignore": "nonrecordable"})
                with http.open(request, timeout=4) as reply:
                    return json.load(reply)
            public = fetch("GET", "/pubkey")["public_key_b64"]
            for method, route, state, version in (
                    ("GET", "evidence", "trusted", 1), ("GET", "evidence", "trusted", 1),
                    ("POST", "admin/revoke", "revoked", 2), ("GET", "evidence", "revoked", 2),
                    ("POST", "admin/restore", "trusted", 3), ("GET", "evidence", "trusted", 3)):
                obj = fetch(method, "/" + route + "/" + subject)
                if (obj["signing_key_b64"] != public or obj["statement"]["subject"] != DEMO
                    or obj["statement"]["version"] != version or obj["statement"]["status"] != state
                    or not p5_source.source.verify_statement(obj)):
                    raise ValueError("unexpected envelope")
        finally:
            server.shutdown()
            thread.join(10)
    if server.journal.failed.is_set():
        raise ValueError("incomplete observations")
    return p5_source.ROOT / "synthetic" / ("p5-source-" + attempt)


def synth_arm(design, strategy):
    pid = design["pair_id"]
    row = dict(pair_id=pid, attempt_id=f"{pid}-{strategy}", strategy=strategy, complete=True,
               operator_uid="fake", operator_uid_end="fake", duration_s=180,
               calls_start=24, calls_end=204, skipped_start=0, skipped_end=1,
               source_complete=True, requests=[], events=[])
    for i, ev in enumerate(design["events"]):
        slot = ev["slot"]
        t0 = ev["offset_ms"] / 1000
        dt = 2 if strategy == "Adaptive" else 3
        row["events"].append(dict(slot=slot, event_id=ev["event_id"], t0_s=t0,
                                  artifact_ref=f"example.invalid/test@sha256:{i:064x}",
                                  trusted_ready=True, signed_verified=True, version_initial=1,
                                  version_revoked=2, state_bounds_s=[t0 + dt, t0 + dt + .1],
                                  accepted_s=list(range(-3, 190, 12))))
        for j in range(15):
            row["requests"].append(dict(id=f"{i}-{j}", slot=slot, at_s=8.9 + j*12, status="OK"))
    return row


class P5(unittest.TestCase):
    def setUp(self):
        self.pair = p5.plan()[0]

    def test_schedule(self):
        plan = p5.plan()
        self.assertEqual(len(plan), 60)
        self.assertEqual(len(set(d["pair_id"] for d in plan)), 60)
        self.assertEqual(plan, p5.plan())
        self.assertNotEqual(plan, p5.plan(1))
        for b in p5.BUDGETS:
            for strategy in p5.STRATEGIES:
                self.assertEqual(sum(d["budget_cpm"] == b and d["order"][0] == strategy
                                     for d in plan), 15)
        for d in plan:
            self.assertEqual({e["slot"] for e in d["events"]}, p5.SLOTS.keys())
            self.assertTrue(all(30000 <= e["offset_ms"] < 130000 for e in d["events"]))

    def test_targets(self):
        for config in p5.candidates():
            self.assertAlmostEqual(config["budget_cpm"], config["nominal_cpm"])
            self.assertLessEqual(max(config["nominal_interval_s"].values()), 20)
        adaptive = p5.candidates()[1]
        self.assertEqual(adaptive["nominal_interval_s"], dict(High=9, Medium=12, Low=18))

    def test_accelerated_plan(self):
        plan = p5.plan(accelerated=True)
        frozen = json.loads((BASE/"manifests/p5-v3.json").read_text())
        self.assertEqual(plan, frozen["pairs"])
        self.assertEqual(len(plan), 60)
        for b in (120, 180):
            self.assertEqual(sum(p["budget_cpm"]==b and p["order"][0]=="Adaptive"
                                 for p in plan), 15)
        for p in plan:
            self.assertTrue(0 <= p["warmup_ms"] < 4000)
            self.assertEqual(p["duration_s"], 72)
            self.assertTrue(all(10000 <= e["offset_ms"] < 28000 for e in p["events"]))
            self.assertEqual(p5_live.schedule(p, False, True), (72, []))
        for cfg in p5.candidates(True):
            self.assertTrue(all(72 % x == 0 for x in cfg["nominal_interval_s"].values()))

    def test_accelerated_manifest(self):
        refs=[f"example.invalid/trg@sha256:{i:064x}" for i in range(12)]
        cfg,deps,atas=p5_live.manifests("trg-dedicated",p5_live.CAMPAIGN,refs,
                                        p5.plan(accelerated=True)[0],"Adaptive",18773,"public")
        for ref,dep,ata in zip(refs,deps,atas,strict=True):
            self.assertEqual(dep["metadata"]["labels"][p5_live.LABEL],p5_live.CAMPAIGN)
            self.assertEqual(ata["spec"]["artifactRef"],ref)
            self.assertEqual(dep["spec"]["template"]["spec"]["containers"][0]["image"],ref)
            self.assertEqual(set(ata["spec"]["enforcementPolicy"].values()),{"audit"})
        with self.assertRaises(ValueError):
            p5_live.manifests("trg-dedicated",p5_live.CAMPAIGN,refs[:-1]+refs[:1],
                              p5.plan(accelerated=True)[0],"Adaptive",18773,"public")

    def test_verified_gzip(self):
        with tempfile.TemporaryDirectory(dir=BASE / "synthetic", prefix="p5-") as directory:
            path = Path(directory)
            src = path / "p5.jsonl"
            src.write_bytes(b'{"seq":1}\n')
            p5_live.compress_journal(path)
            self.assertFalse(src.exists())
            self.assertEqual(p5_replay.read(src), [dict(seq=1)])
            (path / "p5.jsonl.sha256").write_text("wrong")
            with self.assertRaises(ValueError):
                p5_replay.read(src)

    def test_source_time_uncertainty(self):
        row = synth_arm(self.pair, "PeriodicUniform")
        for obs in row["events"]:
            obs["t0_bounds_s"] = [obs["t0_s"]-.05, obs["t0_s"]+.05]
            obs["t0_s"] += .25  # The UTC to monotonic offset changed during this arm.
        vals = p5.analyze_arm(row, self.pair)["classes"]["High"]
        self.assertAlmostEqual(vals["mean_restricted_s"][0], 2.95)
        self.assertAlmostEqual(vals["mean_restricted_s"][1], 3.15)

    def test_counter(self):
        m = 'trustgap_collector_calls_total{source_type="ControlledEvidence",scheduling_strategy="Adaptive"} 1.8e+02'
        self.assertEqual(p5.counter(m, "Adaptive"), 180)
        for bad in ["", m + "\n" + m, m.replace("1.8e+02", "NaN"),
                    m.replace("ControlledEvidence", "Revocation")]:
            with self.assertRaises(ValueError):
                p5.counter(bad, "Adaptive")

    def test_censoring_and_time_bounds(self):
        row = synth_arm(self.pair, "Adaptive")
        obs = row["events"][0]
        obs.update(state_bounds_s=None, observed_through_end=True)
        group = p5.SLOTS[obs["slot"]]
        arm = p5.analyze_arm(row, self.pair)
        self.assertEqual(arm["classes"][group]["censored"], 1)
        self.assertEqual(arm["classes"][group]["horizons"][30]["no"], 1)
        self.assertGreater(arm["classes"][group]["mean_restricted_s"][0], 7)
        obs.update(state_bounds_s=[obs["t0_s"]+4.9, obs["t0_s"]+5.1])
        arm = p5.analyze_arm(row, self.pair)
        self.assertEqual(arm["classes"][group]["horizons"][5]["unknown"], 1)
        self.assertEqual(arm["classes"][group]["share"], 1/3)

    def test_no_false_success(self):
        row = synth_arm(self.pair, "Adaptive")
        row["operator_uid_end"] = "reset"
        with self.assertRaises(ValueError):
            p5.analyze_arm(row, self.pair)
        row["operator_uid_end"] = "fake"
        row["events"][0].update(state_bounds_s=None, observed_through_end=False)
        self.assertEqual(len(p5.analyze([row])["invalid"]), 1)
        row["events"][0].update(observed_through_end=True)
        row["events"][0]["artifact_ref"] = row["events"][1]["artifact_ref"]
        self.assertEqual(len(p5.analyze([row])["invalid"]), 1)

    def test_pairs_and_rate_gate(self):
        designs = [p for p in p5.plan() if p["budget_cpm"] == 60]
        rows = [synth_arm(p, s) for p in designs for s in p["order"]]
        summary = p5.analyze(rows)["budgets"][60]
        self.assertTrue(summary["comparable_rates"])
        self.assertEqual(summary["observed_pairs"], 30)
        contrast = summary["contrast_adaptive_minus_uniform_s"]["High"]
        self.assertAlmostEqual(contrast["lower"]["ci95"][0], -1.1)
        self.assertAlmostEqual(contrast["upper"]["ci95"][1], -.9)
        for row in rows:
            if row["strategy"] == "Adaptive":
                row["requests"] = row["requests"][:-6]
                row["calls_end"] -= 6
        summary = p5.analyze(rows)["budgets"][60]
        self.assertFalse(summary["comparable_rates"])
        self.assertGreater(summary["relative_gap"], p5.TOLERANCE)

    def test_unmatched(self):
        rows = [synth_arm(self.pair, s) for s in reversed(self.pair["order"])]
        summary = p5.analyze(rows)["budgets"][self.pair["budget_cpm"]]
        self.assertEqual(summary["observed_pairs"], 0)
        self.assertEqual(summary["unmatched"], [self.pair["pair_id"]])
        self.assertIsNone(summary["relative_gap"])

    def test_source_on_loopback(self):
        with tempfile.TemporaryDirectory(dir=BASE / "synthetic", prefix="p5-") as directory:
            root = Path(directory)
            (root / "synthetic").mkdir()
            with patch.object(p5_source, "ROOT", root):
                path = local_source_check("example")
                data = [json.loads(line) for line in (path / "access.jsonl").read_text().splitlines()]
                self.assertEqual(len(data), 7)
                self.assertEqual([x.get("request_id") for x in data],
                                 [None,"example-2","example-3",None,"example-5",None,"example-7"])
                self.assertNotIn("nonrecordable", json.dumps(data))
                self.assertTrue(all(x["returncode"] == 0 and x["status"] == "OK" for x in data))
                self.assertTrue(all(x["start"]["mono_ns"] <= x["end"]["mono_ns"] for x in data))
                self.assertEqual(len((path / "evidence_log.jsonl").read_text().splitlines()), 3)
                self.assertEqual(set(x.name for x in path.iterdir()),
                                 {"public.raw", "access.jsonl", "evidence_log.jsonl"})
                with self.assertRaises(FileExistsError):
                    local_source_check("example")
                with self.assertRaises(ValueError):
                    local_source_check("../elsewhere")


if __name__ == "__main__":
    unittest.main()
