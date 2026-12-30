"""Synthetic contract tests only. Never count fixture rows as acquisitions."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import p2analyze as check

S, P = check.NS, check.PERIOD
T = 100 * S


def sample(unit="p2-plan-01"):
    arm, place = check.PLAN[unit]
    policy = T + 2*S if arm == "quarantine" else None
    removal = T + 61*S if policy else None
    rows = []
    for i in range(-8, 308):
        for f in check.FLOWS:
            role = f.split("_")[0]
            local = f.endswith("_health")
            node = "worker2" if place == "inter" and not local else "worker1"
            shift = 300*S if node == "worker1" else 0
            a = T + i*P + 20_000_000
            loss = policy and f == "target" and policy < a < removal
            b = a + (check.TIMEOUT if loss else 1_000_000)
            rows.append(dict(schema="p2/1", campaign="software", attempt="fixture",
                             flow=f, seq=i+8, scheduling_lag_ns=0, event_id=f"{f}.{i}", node=node, clock_id=node,
                             observer_uid=role if local else "client",
                             source_ip="127.0.0.1" if local else "192.0.2.3",
                             dest_uid=role, source_port=30000+i, dest_port=8080,
                             dest_ip="127.0.0.1" if local else
                             ("192.0.2.1" if role == "target" else "192.0.2.2"),
                             status="TIMEOUT" if loss else "OK",
                             http=None if loss else 200, rc=5 if loss else 0,
                             response_uid=None if loss else role,
                             error="connect_timeout" if loss else None,
                             timeout_ns=check.TIMEOUT, start_mono_ns=a+shift, end_mono_ns=b+shift,
                             start_utc_ns=a+1000*S, end_utc_ns=b+1000*S,
                             start=[a-1, a+1], end=[b-1, b+1]))
    return dict(unit=unit, arm=arm, t0=[T-1,T+1], policy=[policy-1,policy+1] if policy else None,
                removal=[removal-1,removal+1] if removal else None, rows=rows,
                signed_ok=True, identity_ok=True, clock_ok=True)


class TestHTTP(unittest.TestCase):
    def invalid(self, d):
        out = check.evaluate(d)
        self.assertEqual(out["status"], "invalid")
        self.assertEqual(out["attribution"], "INCONCLUSIVE")
        self.assertNotIn("target_ok", out)

    def test_all_layouts(self):
        for unit in check.PLAN:
            d = sample(unit)
            result = check.evaluate(d)
            self.assertEqual(result["status"], "ok", result)
            self.assertEqual(result["attribution"], "INCONCLUSIVE")
            self.assertEqual(result["target_n"], 240)
            for name in check.FLOWS[1:]:
                self.assertEqual(result[name + "_ok"], 240)
            if d["arm"] == "quarantine":
                self.assertTrue(result["restored"])
                self.assertEqual(result["target_timeout"], 232)
                self.assertEqual(result["target_ok"], 8)
                self.assertEqual(result["first_loss_ns"], [2200000000-2,2200000000+2])
                self.assertEqual(result["stable_confirm_ns"], [3200000000-2,3200000000+2])
            else:
                self.assertIsNone(result["policy_ns"])
                self.assertIsNone(result["after_policy_ok"])
                self.assertIsNone(result["restored"])

    def test_bad_evidence(self):
        for k in ("signed_ok", "identity_ok", "clock_ok"):
            d = sample()
            d[k] = False
            self.invalid(d)
        for k, v in (("seq", 18), ("scheduling_lag_ns", 1), ("attempt", "alien"), ("node", "alien"),
                     ("source_port", 0), ("timeout_ns", 179000000), ("dest_uid", "alien"),
                     ("dest_ip", "192.0.2.99"), ("start_utc_ns", 1), ("clock_id", "reboot")):
            d = sample()
            d["rows"][100][k] = v
            self.invalid(d)
        with self.assertRaises(ValueError):
            json.loads('{"rows":[],"rows":[]}', object_pairs_hook=check.unique)

    def test_incomplete_windows(self):
        for n in (10, 70):
            d = sample()
            d["rows"] = [x for x in d["rows"] if x["start"][0] < T + n*S]
            if n == 70:
                d["rows"] = [x for x in d["rows"] if x["start"][0] < T+61*S+P]
            self.invalid(d)
        d = sample()
        d["rows"].pop(200)
        self.invalid(d)
        d = sample()
        d["rows"].append(d["rows"][30])
        self.invalid(d)
        d = sample()
        d["rows"] = [x for x in d["rows"] if x["flow"] != "witness_health"]
        self.invalid(d)
        d = sample()
        d["removal"] = [T+59*S,T+59*S]
        self.invalid(d)

    def test_wrong_respondent(self):
        d = sample()
        d["rows"][101]["response_uid"] = "alien"
        self.invalid(d)

    def test_disruptions_and_censoring(self):
        for index, reason in ((1,"CONTROL_DISRUPTED"), (2,"TARGET_UNAVAILABLE")):
            d = sample()
            d["rows"][100+index].update(status="HTTP_ERROR", error="non_200", rc=2, http=503)
            out = check.evaluate(d)
            self.assertEqual((out["status"], out["reason"]), ("failed", reason))
        d = sample()
        for row in d["rows"]:
            if row["status"] == "TIMEOUT":
                row.update(status="HTTP_ERROR", error="non_200", rc=2, http=503)
        result = check.evaluate(d)
        self.assertEqual(result["status"], "censored")
        self.assertIsNone(result["first_loss_ns"])

    def test_five_must_be_consecutive(self):
        d = sample()
        d["rows"][4*(8+12)].update(status="OK",rc=0,http=200,response_uid="target",error=None)
        result = check.evaluate(d)
        self.assertGreater(result["stable_start_ns"][0], result["first_loss_ns"][1]+S)
        self.assertGreater(result["stable_confirm_ns"][0], 4*S)

    def test_restore_failure(self):
        d = sample()
        for r in d["rows"]:
            if r["flow"] == "target" and r["start"][0] > T+61*S:
                r.update(status="REFUSED",rc=4,http=None,response_uid=None,error="connect_refused")
        out = check.evaluate(d)
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["reason"], "RESTORATION_FAILED")
        self.assertFalse(out["restored"])


if __name__ == "__main__":
    unittest.main()
