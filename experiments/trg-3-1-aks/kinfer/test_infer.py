#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression fixtures. All identifiers, signals and time values are synthetic."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import infer as f

HOOK = "validating.test.kyverno"
PLAN = HERE.parent/"kyverno"/"plan.jsonl"


def h(label):
    return f.digest(str(label).encode("ascii"))


def ev(start, end, label, **kwargs):
    return dict(at=["A", start, end], proof=h(label), **kwargs)


def fixture(arm="K4"):
    """Tiny synthetic position. 'A' is one monotonic clock in arbitrary ns."""
    row = dict(id="sample-"+arm, arm=arm, famille="nominal", bloc="W1", ordre=1, stimulus="warm")
    channel = dict(author="system:serviceaccount:trg31-bg-system:"+(
        "controller" if arm in ("K3", "K4") else "advisory"), state="REVOKED", digest=f.BLUE,
        rule=h("rule"), workload_uid="bw", channel_uid="bc", assessment_uid="ba")
    events = dict(
        withdrawal=ev(10, 12, "rule", ack=True),
        decision=ev(20, 22, "dec", ack=True, generation=4, isolation="drain", **channel),
        switch=ev(40, 42, "switch", ack=True),
        full=ev(50, 52, "full", ack=True, generation=5, isolation="full", **channel))
    if arm in ("K3", "K4"):
        events["anchor"] = ev(15, 17, "anchor", ack=True, generation=4, state="REVOKED",
                              rule=h("rule"), workload_uid="bw")
    if arm != "K1":
        events["native_webhook"] = ev(23, 24, "npw", ack=True, policy_uid="npw", channel_uid="bc")
        events["native_full"] = ev(53, 54, "npf", ack=True, policy_uid="npf", channel_uid="bc")
    review = ev(28, 29, "review", review_id="rv", response_id="rv", api_id="apiB", join=h("link"),
                hook=HOOK, result="deny", policy="trg31-admit-blue", reason="TRG-K-DECISION-blue")
    common = dict(slot=1, phase="after", dry_run=False, operation="CREATE", resource="pods",
                  namespace="trg31-bg", signature_ok=h("sig"), lineage_ok=h("owner"))
    admissions = [dict(side="blue", workload_uid="bw", digest=f.BLUE, reviews=[review],
                       api=ev(27, 30, "apiB", id="apiB", outcome="denied", code=403, reported_hook=HOOK),
                       **common),
                  dict(side="green", workload_uid="gw", digest=f.GREEN,
                       api=ev(31, 33, "apiG", id="apiG", outcome="admitted", code=201, created_uid="g2"),
                       **common)]
    traffic = []
    for i, (start, name) in enumerate(((1, "blue"), (32, "blue"), (70, "green")), 1):
        traffic.append(ev(start, start+1, "request"+str(i), id="t"+str(i), slot=i, attempts=1, bytes=20,
                          result="ok", code=200, expected=h(i), received=h(i), pool=name, backend_ack=h("ack"+str(i))))
    network = []
    for series in f.NETWORK:
        application = series.startswith("full_app.")
        full = series.startswith("full_")
        port = 443 if application else 8443
        start = 60 if full else 30
        fresh = series.endswith(".fresh")
        token = {"syn": h("syn"+series)} if fresh else {"continuity": h("session"+series)}
        peer = dict(port=port, pod_uid="b", digest=f.BLUE)
        network.append(ev(start, start+9, "test"+series, slot=1, series=series,
            baseline=ev(2, 4, "base"+series, session="old", ok=True, reply=h("baseline"), **peer),
            blue=ev(start+1, start+8, "trial"+series, result="timeout", flow=h("flow"+series),
                    session="new" if fresh else "old", **token, **peer),
            witness=ev(start+1, start+4, "green"+series, pod_uid="g", digest=f.GREEN, port=port,
                       ok=True, reply=h("green")),
            drop=ev(start+2, start+3, "packet"+series, kind="packet_drop", pod_uid="b", port=port,
                    flow=h("flow"+series), policy="trg31-native-"+("full" if full else "webhook"),
                    policy_uid="npf" if full else "npw")))
    data = dict(id=row["id"], schema="ky.observations/1", arm=arm, status="completed", plan_sha256=h("plan"),
                clocks={"A": dict(valid=[0, 100], offset=[1000, 2000], boot="hostA")},
                kyverno_hooks=[HOOK], configuration=h("inventory"),
                binding=dict(blue=dict(pod_uid="b", workload_uid="bw", channel_uid="bc",
                                       assessment_uid="ba", min_gen=4),
                             green=dict(pod_uid="g", workload_uid="gw")),
                schedule=dict(proof=h("registered"), pattern=h("pattern"), blue=1, green=1, traffic=3,
                              **{series: 1 for series in f.NETWORK}),
                events=events, network=network, admissions=admissions, traffic=traffic)
    return row, data


class Times(unittest.TestCase):
    def test_bounds_and_same_boot(self):
        c = f.Clocks(dict(A=dict(valid=[0, 40], offset=[1000, 2000], boot="hostA"),
                          B=dict(valid=[0, 40], offset=[1100, 1200], boot="hostB")))
        self.assertEqual(c.delta(["A", 10, 12], ["A", 20, 23]), [8, 13])
        self.assertEqual(c.delta(["A", 10, 12], ["B", 20, 23]), [-892, 213])
        self.assertFalse(c.after(["A", 10, 12], ["B", 20, 23]))
        self.assertIsNone(c.delta(["A", 10, 12], ["A", 39, 41]))
        self.assertIsNone(c.delta(["A", 10, 12], ["X", 20, 23]))

    def test_bad_clock(self):
        with self.assertRaises(ValueError):
            f.Clocks(dict(X=dict(valid=[1, 0], offset=[0, 1], boot="b")))

    def test_outward_medians(self):
        self.assertEqual(f.median_bounds([[-8, -5], [-1, 0]]), [-5, -2])
        self.assertIsNone(f.median_bounds([]))

    def test_truncated_duplicate(self):
        for raw in (b'{}', b'{"a":1,"a":2}\n', b'{"a":NaN}\n'):
            with self.assertRaises(ValueError):
                list(f.lines(raw))


class Position(unittest.TestCase):
    def setUp(self):
        self.row, self.data = fixture()
        self.a = self.data["admissions"][0]
        self.rv = self.a["reviews"][0]
        self.n = self.data["network"][0]

    def read(self):
        return f.Trial(self.row, self.data).analyze()

    def test_complete(self):
        t = self.read()
        self.assertEqual(t["issues"], [])
        self.assertEqual(set(t["properties"].values()), {f.CONFIRMED})
        self.assertEqual(t["chronology"]["withdrawal"], [0, 0])
        self.assertEqual(t["latency"], dict(decision_ns=[8, 12], blue_ns=[15, 20], green_ns=[19, 23],
                                            switch_ns=[28, 32], webhook_ns=[20, 23], full_ns=[50, 53]))
        self.assertEqual(t["counts"]["traffic"]["verified_bytes"], 60)

    def test_multiple_vetoes(self):
        self.a["reviews"].append(ev(28, 29, "check", review_id="r2", response_id="r2", api_id="apiB",
                                    join=h("j2"), result="deny", hook=f.GUARD, reason="authorization"))
        self.a["api"]["reported_hook"] = f.GUARD
        out = self.read()["admissions"][0]
        self.assertEqual(out["decision_origin"], "trg.authorization")
        self.assertEqual(out["responding_denials"], ["kyverno.decision", "trg.authorization"])
        del self.a["api"]["reported_hook"]
        self.assertEqual(self.read()["admissions"][0]["decision_origin"], "unresolved")

    def test_match_both_ids_policy_and_time(self):
        for change in (dict(response_id="another"), dict(api_id="other"), dict(join=None),
                       dict(policy="trg31-admit-green"), dict(at=["A", 31, 33])):
            with self.subTest(change=change):
                self.a["reviews"] = [{**self.rv, **change}]
                self.assertEqual(self.read()["properties"]["blue_denied"], f.UNKNOWN)

    def test_wrong_reason(self):
        self.rv.update(policy="trg31-cosign", reason="TRG-K-SIGNATURE")
        out = self.read()
        self.assertEqual(out["admissions"][0]["decision_origin"], "kyverno.signature")
        self.assertEqual(out["properties"]["blue_denied"], f.UNKNOWN)

    def test_fail_closed_not_veto(self):
        self.a["api"].update(outcome="webhook_error", code=500)
        self.a["reviews"] = []
        out = self.read()
        self.assertEqual(out["admissions"][0]["decision_origin"], "error.kyverno_webhook")
        self.assertEqual(out["properties"]["blue_denied"], f.UNKNOWN)

    def test_admitted_blue(self):
        self.a["api"].update(outcome="admitted", code=201, created_uid="b2")
        self.a["reviews"] = []
        self.assertEqual(self.read()["properties"]["blue_denied"], f.REFUTED)

    def test_dry(self):
        self.row["famille"] = "qualification"
        self.a.update(phase="challenge", dry_run=True)
        self.data["admissions"] = [self.a]
        t = self.read()
        self.assertFalse(t["eligible"])
        self.assertEqual(set(t["properties"].values()), {f.UNKNOWN})
        self.assertEqual(t["admissions"][0]["decision_origin"], "kyverno.decision")

    def test_channel_challenge(self):
        self.rv.update(policy="trg31-channel-blue", reason="TRG-K-CHANNEL-blue")
        self.a.update(phase="challenge", operation="UPDATE", resource="configmaps", dry_run=True)
        t = self.read()
        self.assertEqual(t["admissions"][0]["decision_origin"], "kyverno.channel")
        self.assertEqual(t["properties"]["blue_denied"], f.UNKNOWN)

    def test_missing_configuration(self):
        del self.data["configuration"]
        t = self.read()
        self.assertFalse(t["eligible"])
        self.assertIn("missing_configuration", t["issues"])
        self.assertEqual(t["admissions"][0]["decision_origin"], "unresolved")

    def test_missing_channel_or_anchor(self):
        for change in (dict(generation=3), dict(channel_uid="other"), dict(author="advisory"), dict(ack=False)):
            row, data = fixture()
            data["events"]["decision"].update(change)
            t = f.Trial(row, data).analyze()
            self.assertEqual(t["properties"]["blue_denied"], f.UNKNOWN)
            self.assertIn("unverified_decision", t["issues"])
        del self.data["events"]["anchor"]
        self.assertIn("missing_anchor", self.read()["issues"])

    def test_direct_full(self):
        self.data["events"]["decision"]["isolation"] = "full"
        del self.data["events"]["full"]
        self.assertEqual(self.read()["properties"]["full_confinement"], f.CONFIRMED)

    def test_unrelated_drop(self):
        self.n["drop"]["flow"] = h("unrelated")
        self.assertEqual(self.read()["properties"]["webhook_refused"], f.UNKNOWN)
        self.n["drop"]["kind"] = "counter_delta"
        self.n["drop"]["flow"] = self.n["blue"]["flow"]
        self.assertEqual(self.read()["properties"]["webhook_refused"], f.UNKNOWN)

    def test_missing_control(self):
        del self.n["witness"]
        t = self.read()
        self.assertIn("missing_positive_witness", t["issues"])
        self.assertEqual(t["properties"]["webhook_refused"], f.UNKNOWN)
        self.assertEqual(t["properties"]["green_admitted"], f.CONFIRMED)

    def test_ingress_not_application(self):
        self.data["network"][-1]["blue"].update(result="ok", reply=h("reply"))
        t = self.read()
        self.assertEqual(t["properties"]["full_confinement"], f.REFUTED)
        self.assertEqual(t["properties"]["webhook_refused"], f.CONFIRMED)

    def test_session_not_port(self):
        del self.n["blue"]["syn"]
        self.data["network"][-1]["blue"]["session"] = "reconnected"
        out = self.read()
        self.assertIn("unproven_session", out["issues"])
        for prop in ("webhook_refused", "full_confinement"):
            self.assertEqual(out["properties"][prop], f.UNKNOWN)

    def test_no_policy_attribution_by_timing(self):
        self.n["drop"]["policy_uid"] = "unrelated"
        before, other = self.read()["network"][:2]
        self.assertEqual(before["packet_origin"], "observed_unattributed")
        self.assertEqual(other["packet_origin"], "cilium.policy")

    def test_no_traffic_repair(self):
        self.data["traffic"][1]["attempts"] = 2
        self.assertEqual(self.read()["properties"]["continuity"], f.REFUTED)
        self.data["traffic"].pop(1)
        self.assertEqual(self.read()["properties"]["continuity"], f.UNKNOWN)
        self.assertEqual(self.read()["counts"]["traffic"]["missing"], 1)

    def test_missing_pre_or_post(self):
        for index in (0, 2):
            row, data = fixture()
            del data["traffic"][index]["backend_ack"]
            self.assertEqual(f.Trial(row, data).analyze()["properties"]["continuity"], f.UNKNOWN)

    def test_censored_keeps_adverse_only(self):
        self.data["status"] = "censored"
        self.data["traffic"][1].update(result="error")
        out = self.read()
        self.assertEqual(out["properties"]["continuity"], f.REFUTED)
        self.assertEqual(out["properties"]["green_admitted"], f.UNKNOWN)

    def test_duplicate_slot(self):
        self.data["network"].append(deepcopy(self.n))
        with self.assertRaises(ValueError):
            self.read()

    def test_duplicate_packet(self):
        self.n["drop"]["proof"] = self.data["network"][1]["drop"]["proof"]
        with self.assertRaises(ValueError):
            self.read()


class Pairing(unittest.TestCase):
    def setUp(self):
        self.rows, self.observed, self.trials = [], {}, []
        for arm in f.ARMS:
            row, record = fixture(arm)
            self.rows.append(row)
            self.observed[row["id"]] = record
            self.trials.append(dict(id=row["id"], block=row["bloc"], **f.Trial(row, record).analyze()))

    def read(self):
        return f.paired(self.rows, self.trials, self.observed)

    def test_intervals(self):
        t = self.read()
        self.assertEqual([x["contrast"] for x in t], ["K2-K1", "K3-K2", "K4-K3"])
        self.assertEqual(t[0]["latency_difference_ns"]["decision_ns"], [-4, 4])
        self.assertEqual(t[0]["change"]["green_admitted"], 0)

    def test_unmatched(self):
        self.observed["sample-K3"]["schedule"]["pattern"] = h("different")
        t = self.read()
        self.assertFalse(t[0]["exclusions"])
        for x in t[1:]:
            self.assertIn("unmatched_schedule", x["exclusions"])
            self.assertIsNone(x["change"]["green_admitted"])

    def test_fault_missing_reference(self):
        row, data = fixture()
        row.update(stimulus="agent-down", famille="panne", paire="control")
        self.trials.append(dict(id="control", block=row["bloc"], **f.unobserved()))
        t = f.paired([row], self.trials, self.observed)[0]
        self.assertIn("missing_control", t["exclusions"])
        self.assertTrue(all(v is None for v in t["latency_difference_ns"].values()))
        self.assertIn("unproven_fault", f.Trial(row, data).analyze()["issues"])


@unittest.skipUnless(PLAN.is_file(), "Optional integration uses the adjacent published plan")
class PublishedPlan(unittest.TestCase):
    def setUp(self):
        raw = PLAN.read_bytes()
        self.sha = f.digest(raw)
        self.rows = list(f.lines(raw))

    def test_empty(self):
        report = f.analyze(self.rows, [], self.sha)
        self.assertEqual(report["summary"]["status"]["NOT_RUN"], 34)
        self.assertEqual(len(report["pairs"]), 19)
        self.assertEqual(len(report["summary"]["fault_pairs"]["missing_controls"]), 7)
        self.assertEqual(report["summary"]["contrasts"]["K4-K3"]["planned"], 4)

    def test_duplicate_position_pin(self):
        row = self.rows[5]
        d = dict(schema="ky.observations/1", plan_sha256=self.sha, id=row["id"], arm=row["arm"], status="failed")
        with self.assertRaises(ValueError):
            f.analyze(self.rows, [d, d], self.sha)
        with self.assertRaises(ValueError):
            f.analyze(self.rows, [d], h("other"))

    def test_export_refuses_existing_destination(self):
        with tempfile.TemporaryDirectory() as root:
            top = Path(root)
            stream = top/"obs.jsonl"
            out = top/"out"
            row = self.rows[6]
            _, data = fixture(row["arm"])
            data.update(id=row["id"], plan_sha256=self.sha)
            stream.write_bytes((json.dumps(data)+"\n").encode())
            f.export(PLAN, stream, out, self.sha)
            s = json.loads((out/"summary.json").read_text())
            self.assertEqual(s["status"]["completed"], 1)
            self.assertEqual(s["status"]["NOT_RUN"], 33)
            with self.assertRaises(FileExistsError):
                f.export(PLAN, stream, out, self.sha)


if __name__ == "__main__":
    unittest.main()
