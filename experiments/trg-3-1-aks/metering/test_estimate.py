# SPDX-License-Identifier: Apache-2.0
"""Synthetic data only. No Azure operations and no host output files."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import estimate as meter


def pack(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


def sample():
    start = "2026-12-29T00:00:00Z"
    first = dict(name="aci-trg31-sample-01", state="Succeeded", process="Terminated", exit=0,
                 start=start, end="2026-12-29T01:00:00Z", cpu=1.2, gib=2.15, source="a"*64)
    loss = dict(name=meter.LOSS, state="Stopped", process=None, exit=None, start=None, end=None,
                cpu=1, gib=1, source=None)
    stop = dict(target="ACI", scope="dedicated", reason="LOST_PROGRESS", last_progress_utc=start,
                stop_utc="2026-12-29T00:15:00Z", confirmed_utc="2026-12-29T00:16:00Z", state="Stopped",
                verified=True, kept=2, lease_sha256="b"*64, watchdog="Disabled")
    flows = [dict(name="stop-" + x["name"], state="Disabled") for x in (first, loss)]
    flows.append(dict(name=meter.GUARD, state="Enabled"))
    tasks = [dict(id="r1", state="Failed", cpu=2, start=start, end="2026-12-29T00:01:00Z", outputs=["@"]),
             dict(id="r2", state="Succeeded", cpu=2, start=start, end="2026-12-29T00:04:00Z",
                  outputs=["demo@sha256:" + "d"*64])]
    return dict(scope="dedicated ARM only", survey_utc="2026-12-30T00:00:00Z", registered=start,
                aci=[first, loss], workflows=flows, acr=tasks, target=[], resources=10), stop


def calc(survey, stop):
    raw = pack(stop)
    return meter.estimate(pack(survey), raw, meter.digest(raw))


class Checks(unittest.TestCase):
    def test_exact_costs_and_overlap(self):
        rep = calc(*sample())
        self.assertIs(rep["authorizes_aks"], False)
        self.assertTrue(rep["verified_loss_fallback"] and rep["financial_review_required"])
        self.assertIsNone(rep["eur"]["converted_amount"])
        self.assertEqual(rep["clock"]["elapsed_seconds"], 4860)
        self.assertEqual(rep["clock"]["resolution_scenario_seconds"], 4864)
        self.assertEqual(rep["clock"]["rated_vcpu_seconds"], 8760)
        self.assertEqual(rep["aci"]["cost_usd"], "0.123234")
        self.assertEqual(rep["acr_tasks"]["cost_usd"], "0.060000")
        self.assertEqual(rep["usd"]["registry_elapsed"], "0.166600")
        self.assertEqual(rep["usd"]["private_30d_reserve"], "1.920000")
        self.assertEqual(rep["usd"]["projected_subtotal"], "3.422150")
        self.assertEqual(rep["usd"]["partial_margin"], "71.577850")
        self.assertNotIn(b"aci-trg31", pack(rep))

    def test_single_stale_state_exception(self):
        survey, stop = sample()
        row = survey["aci"][1]
        row.update(process="Running", start=stop["last_progress_utc"])
        self.assertTrue(calc(survey, stop)["stale_loss_process"])
        row.update(process="Terminated", exit=137, end=stop["stop_utc"])
        rep = calc(survey, stop)
        self.assertFalse(rep["verified_loss_fallback"])
        self.assertEqual(rep["clock"]["elapsed_seconds"], 4800)
        row.update(end="2026-12-29T00:17:00Z")
        with self.assertRaises(meter.Refusal):
            calc(survey, stop)

    def test_ambiguous_or_incomplete_inventory(self):
        for change in (
            lambda s: s.update(scope="unknown"), lambda s: s.update(resources=1),
            lambda s: s.update(target=[dict(kind="AKS", state="Running")]),
            lambda s: s.update(target=[dict(kind="AKS", state="Stopped")]),
            lambda s: s.update(target=None), lambda s: s.update(registered=None),
            lambda s: s.update(acr=[]), lambda s: s.update(aci=[]),
            lambda s: s.update(survey_utc="2027-01-05T22:00:00Z"),
            lambda s: s["aci"].append(s["aci"][0]), lambda s: s["acr"].append(s["acr"][0]),
            lambda s: s["workflows"].pop(), lambda s: s["workflows"][1].update(state="Enabled"),
            lambda s: s["workflows"][2].pop("state"),
            lambda s: s["workflows"].append(dict(name="extra", state="Disabled")),
        ):
            s, control = sample()
            change(s)
            with self.assertRaises(meter.Refusal):
                calc(s, control)

    def test_no_push_is_billable(self):
        s, control = sample()
        expected = calc(s,control)["acr_tasks"]["cost_usd"]
        s["acr"][1].update(verification_only=True)
        with self.assertRaises(meter.Refusal):
            calc(s,control)
        s["acr"][1].update(outputs=["@"])
        self.assertEqual(calc(s,control)["acr_tasks"]["cost_usd"], expected)

    def test_bad_jobs(self):
        for change in (dict(state="Running"), dict(state=None), dict(process="Running"), dict(exit=1),
                       dict(source=None), dict(cpu=True), dict(gib=0), dict(start=None), dict(end=None),
                       dict(end="2026-12-28T22:00:00Z"), dict(end="2027-01-02T00:00:00Z")):
            s, control = sample()
            s["aci"][0].update(change)
            with self.assertRaises(meter.Refusal):
                calc(s, control)
        for change in (dict(cpu=0), dict(cpu=4), dict(state="Running"), dict(state="Queued"),
                       dict(state="Succeeded"), dict(start=None), dict(end=None)):
            s, control = sample()
            s["acr"][0].update(change)
            with self.assertRaises(meter.Refusal):
                calc(s, control)

    def test_loss_proof(self):
        s, control = sample()
        for change in (dict(verified=False), dict(watchdog="Enabled"), dict(kept=1),
                       dict(reason="LOST_LEASE"), dict(scope="foreign"), dict(state="Running"),
                       dict(stop_utc="2026-12-29T00:14:59Z"), dict(confirmed_utc="2026-12-29T00:10:00Z")):
            with self.assertRaises(meter.Refusal):
                calc(s, dict(control, **change))
        for args in ((), (pack(control), "f"*64)):
            with self.assertRaises(meter.Refusal):
                meter.estimate(pack(s), *args)

    def test_lexical_ambiguity(self):
        for raw in (b'{"key":1,"key":2}', b'{"cpu":NaN}', b'{"value":Infinity}'):
            with self.assertRaises(meter.Refusal):
                meter.decode(raw)

    def test_uncreated_workflow_needs_exact_evidence(self):
        s, control = sample()
        pin = meter.digest(pack(control))
        name = "aci-trg31-scope-01"
        workflow = "stop-" + name
        entry = dict(name=name, workflow=workflow, state="Disabled", failure_utc="2026-12-29T23:32:45Z",
                     error="ContainerGroupQuotaReached", quota="StandardCores", used=10, limit=10,
                     group_absent=True, compute_started=False, verified=True)
        proof = dict(schema="trg.aks.not-started/1", scope="dedicated ARM only", entries=[entry])

        def check(data):
            b = pack(data)
            return meter.estimate(pack(s), pack(control), pin, b, meter.digest(b))

        baseline = calc(s, control)
        with self.assertRaises(meter.Refusal):
            check(proof)
        s["workflows"].append(dict(name=workflow, state="Disabled"))
        with self.assertRaises(meter.Refusal):
            calc(s, control)
        with self.assertRaises(meter.Refusal):
            meter.estimate(pack(s), pack(control), pin, pack(proof), "f"*64)
        result = check(proof)
        self.assertEqual(result["not_started_count"], 1)
        self.assertEqual(result["usd"], baseline["usd"])
        self.assertEqual(result["clock"], baseline["clock"])
        for bad in [dict(entries=[]), dict(entries=[entry, entry]), dict(unknown=True)]:
            with self.assertRaises(meter.Refusal):
                check(dict(proof, **bad))
        for bad in (dict(group_absent=False), dict(compute_started=True), dict(verified=1),
                    dict(state="Enabled"), dict(workflow="stop-other"), dict(error="other"),
                    dict(used=8), dict(quota="other"), dict(failure_utc="2026-12-31T23:32:45Z")):
            with self.assertRaises(meter.Refusal):
                check(dict(proof, entries=[dict(entry, **bad)]))
        s["workflows"][-1]["state"] = "Enabled"
        with self.assertRaises(meter.Refusal):
            check(proof)
        s["workflows"][-1]["state"] = "Disabled"
        s["aci"].append(dict(s["aci"][0], name=name))
        with self.assertRaisesRegex(meter.Refusal, "not_started_conflict"):
            check(proof)
        s["aci"][-1].update(state="Running", process="Running", end=None)
        with self.assertRaisesRegex(meter.Refusal, "aci_active_or_unsettled"):
            check(proof)

    def test_partial_overrun_does_not_authorize(self):
        s, proof = sample()
        s.update(survey_utc="2027-01-04T00:00:00Z")
        s["acr"][0].update(end=s["survey_utc"])
        result = calc(s, proof)
        self.assertTrue(result["usd"]["observed_or_projected_limit_reached"])
        self.assertLess(result["clock"]["partial_seconds_left"], 0)
        self.assertFalse(result["authorizes_aks"])


if __name__ == "__main__":
    unittest.main()
