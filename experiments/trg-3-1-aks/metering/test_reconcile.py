# SPDX-License-Identifier: Apache-2.0
"""Synthetic reconciliation cases for the private Azure runner, no network."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reconcile as r
from test_estimate import sample, pack


def pin(value):
    raw = pack(value)
    return raw, r.m.digest(raw)


def retired(job, marker="a"):
    return dict(name=job["name"], state=job["state"], archive_sha256=r.m.digest(("archive"+marker).encode()),
                log_sha256=r.m.digest(("log"+marker).encode()), log_bytes=123, copies_verified=2,
                arm_absent=True, verified_utc="2026-12-30T00:01:00Z")


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.a, self.stop = sample()
        self.b = deepcopy(self.a)
        self.b.update(survey_utc="2026-12-30T00:10:00Z")
        self.rec = dict(schema="trg.aci.retired/1", entries=[retired(self.b["aci"].pop(0))])

    def calc(self, no_push=(), middle=None, extra=None):
        rows = [self.a] + ([middle] if middle else []) + [self.b]
        return r.reconcile([pin(s) for s in rows], pin(self.rec), pin(self.stop),
                           pin(extra) if extra else None, no_push)

    def test_preserve_no_double_count(self):
        result = self.calc()
        baseline = r.m.estimate(pin(self.a)[0], *pin(self.stop))
        self.assertEqual(result["aci"], baseline["aci"])
        self.assertEqual(result["acr_tasks"], baseline["acr_tasks"])
        self.assertEqual(result["clock"]["elapsed_seconds"], baseline["clock"]["elapsed_seconds"])
        self.assertEqual(result["usd"]["projected_subtotal"], baseline["usd"]["projected_subtotal"])
        self.assertEqual(result["usd"]["registry_elapsed_seconds"], 87000)
        self.assertEqual(result["retired_subset_included"]["elapsed_seconds"], 3600)
        self.assertEqual(result["retained_aci_count"], 1)
        self.assertIs(result["authorizes_aks"], False)
        self.assertNotIn(b"aci-trg31", pack(result))

    def test_empty_after_and_loss_fallback(self):
        self.rec["entries"].append(retired(self.b["aci"].pop(), "b"))
        result = self.calc()
        self.assertEqual(result["aci"], result["retired_subset_included"])
        self.assertTrue(result["verified_loss_fallback"])
        self.assertEqual(result["clock"]["elapsed_seconds"], 4860)

    def test_failed_check_remains_billable(self):
        row=dict(id="ddg", state="Failed", cpu=2, start="2026-12-30T00:01:00Z",
                 end="2026-12-30T00:02:00Z", outputs=["@"])
        self.b["acr"].append(row)
        totals=self.calc(["ddg"])
        self.assertEqual(totals["acr_tasks"]["cost_usd"],"0.072000")
        self.assertEqual([x["state"] for x in totals["acr_tasks"]["rows"] if x["alias"]==r.m.digest(b"ddg")[:24]],["Failed"])
        for bad in (dict(state="Running"),dict(outputs=["abc@sha256:"+"a"*64])):
            self.b["acr"][-1]=dict(row,**bad)
            with self.assertRaises(r.m.Refusal):self.calc(["ddg"])

    def test_added_aci_and_no_push(self):
        job = dict(self.a["aci"][0], name="aci-trg31-sample-02", start="2026-12-30T00:01:00Z",
                   end="2026-12-30T00:02:00Z", state="Failed", exit=1)
        self.b["aci"].append(job)
        self.b["workflows"].append(dict(name="stop-" + job["name"], state="Disabled"))
        self.b["acr"].append(dict(id="ddd", state="Succeeded", cpu=2, start=job["start"],
                                  end=job["end"], outputs=["@"]))
        result = self.calc()
        self.assertEqual(result["aci"]["count"], 3)
        self.assertEqual(result["acr_tasks"]["count"], 3)
        self.assertEqual(result["clock"]["elapsed_seconds"], 4980)
        self.assertEqual(result["acr_tasks"]["cost_usd"], "0.072000")
        self.b["acr"].append(dict(self.b["acr"][-1], id="ddx", outputs=[]))
        with self.assertRaises(r.m.Refusal):
            self.calc()
        self.assertEqual(self.calc(["ddx"])["clock"]["elapsed_seconds"], 5040)
        for ids in (["ddx", "ddx"], ["ddx", "unused"], ["r2", "ddx"]):
            with self.assertRaises(r.m.Refusal):
                self.calc(ids)
        self.b["acr"][-1].update(state="Running")
        with self.assertRaises(r.m.Refusal):
            self.calc(["ddx"])

    def test_invalid_archive(self):
        for mutation in (dict(state="Failed"), dict(copies_verified=1), dict(copies_verified=True),
                         dict(name=r.m.LOSS), dict(log_bytes=0), dict(archive_sha256="X"),
                         dict(log_sha256=r.m.digest(b"")), dict(arm_absent=False),
                         dict(verified_utc="2026-12-29T23:59:59Z"), dict(verified_utc="2026-12-31T12:00:00Z")):
            with self.subTest(mutation=mutation), self.assertRaises(r.m.Refusal):
                obj = deepcopy(self.rec)
                obj["entries"][0].update(mutation)
                r.reconcile([pin(self.a), pin(self.b)], pin(obj), pin(self.stop))
        self.rec["entries"] *= 2
        with self.assertRaises(r.m.Refusal):
            self.calc()
        self.rec["entries"] = []
        with self.assertRaises(r.m.Refusal):
            self.calc()

    def test_changed_held_groups_and_missing_history(self):
        for mutation in (lambda s: s["aci"][0].update(state="Running"),
                         lambda s: s["aci"][0].update(cpu=2),
                         lambda s: s["aci"].append(s["aci"][0]),
                         lambda s: s["acr"].pop(), lambda s: s["acr"][0].update(cpu=1),
                         lambda s: s["acr"][0].update(end="2026-12-29T00:01:01Z"),
                         lambda s: s["acr"].append(s["acr"][0]),
                         lambda s: s["workflows"].pop(0),
                         lambda s: s["workflows"][0].update(state="Enabled"),
                         lambda s: s.update(survey_utc=self.a["survey_utc"]),
                         lambda s: s.update(registered="2026-12-29T00:00:01Z"),
                         lambda s: s.update(target=[dict(kind="AKS", state="Stopped")])):
            value = deepcopy(self.b)
            mutation(value)
            with self.assertRaises(r.m.Refusal):
                r.reconcile([pin(self.a), pin(value)], pin(self.rec), pin(self.stop))

    def test_reappearing_id(self):
        mid = deepcopy(self.b)
        mid.update(survey_utc="2026-12-30T00:05:00Z")
        self.assertEqual(self.calc(middle=mid)["aci"]["count"], 2)
        self.b["aci"].append(self.a["aci"][0])
        with self.assertRaisesRegex(r.m.Refusal, "returned_job"):
            self.calc(middle=mid)

    def test_pins(self):
        bad = "c"*64
        for suspect in (0, 1, 2, 3):
            values = [pin(x) for x in (self.a, self.b, self.rec, self.stop)]
            values[suspect] = values[suspect][0], bad
            with self.assertRaises(r.m.Refusal):
                r.reconcile(values[:2], values[2], values[3])

    def test_not_started_does_not_authorize_reuse(self):
        name = "aci-trg31-scope-01"
        entry = dict(name=name, workflow="stop-" + name, state="Disabled", failure_utc="2026-12-29T23:32:45Z",
                     error="ContainerGroupQuotaReached", quota="StandardCores", used=10, limit=10,
                     group_absent=True, compute_started=False, verified=True)
        for row in (self.a, self.b):
            row["workflows"].append(dict(name=entry["workflow"], state="Disabled"))
        proof = dict(schema="trg.aks.not-started/1", scope="dedicated ARM only", entries=[entry])
        self.assertEqual(self.calc(extra=proof)["aci"]["count"], 2)
        self.b["aci"].append(dict(self.a["aci"][0], name=name, start=self.a["survey_utc"], end=self.b["survey_utc"]))
        with self.assertRaises(r.m.Refusal):
            self.calc(extra=proof)


if __name__ == "__main__":
    unittest.main()
