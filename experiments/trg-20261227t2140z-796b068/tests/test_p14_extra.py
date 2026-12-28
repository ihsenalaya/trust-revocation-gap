"""Mini-données locales, sans aucune lecture de traces ni connexion."""
import unittest
from tools.p14_extra import audit, episodes, followup, SECOND

S = SECOND


def task(name, long=False):
    return dict(exp="p1" if long else "p4", id=name, block=1, profile="grace0" if long else name)


def attempt(plan, status, idx, retry=None):
    return dict(stage="main", trial=plan["id"], plan=plan, attempt=idx, status=status, retry_of=retry)


def replay(t, long=False):
    stats = {str(i): dict(reappearances=[], unknown=0, gaps=0) for i in range(5)}
    c = dict(confirmed=[3*S, 4*S], cessation=[2*S, 3*S])
    probes = dict(api=c, cri=c, linux=c)
    return dict(attempt=t["attempt"], profile=t["plan"]["profile"], long=long, pilot=False, block=1,
                complete=True, validation=dict(matched=True), status=t["status"], follow_s=60.3,
                observers=dict(replicas={"a": probes, "b": probes}, stats=stats,
                               replacement_cids=[], replacement_uids=[], **probes),
                final_observations={str(i): dict(seen_ns=[65*S, 66*S]) for i in range(5)},
                global_contrasts_ns={"api_first_minus_t0": [S, 2*S]}, reappearances=[])


def episode(probe):
    return dict(probe=probe, uid="new", cid="id1", episode=1, new_uid=True, new_cid=True, host="worker",
                first="e1", last="e2", first_absent="e3", observations=3, minimum_observed_span_ns=S,
                appearance_ns=[5*S, 6*S], first_observed_minus_t0_ns=[5*S, 6*S], delay_ns=[5*S, 6*S],
                cessation_ns=[7*S, 8*S], cessation_minus_t0_ns=[7*S, 8*S], duration_ns=[S, 3*S],
                previous_absent=None if probe == "linux" else "e0", censored=False)


class Extra(unittest.TestCase):
    def test_retry_and_nonfavorable(self):
        g, s, d, x = task("grace0"), task("sigterm"), task("default"), task("extra", True)
        reg = [attempt(g, "invalid", "a"), attempt(g, "failed", "b", "a"), attempt(s, "ok", "c")]
        rows = [replay(r) for r in reg[1:]]
        report = audit({"main": [g, s, d, x]}, reg, rows)
        shared = report["cells"]["P1/shared"]
        self.assertEqual((shared["launched"], shared["attempts"], shared["unrun"]), (2, 3, 1))
        self.assertEqual((shared["completed"], shared["recovered"], shared["failed_or_censored"]), (2, 1, 1))
        m = shared["first_metrics"]["api_first_minus_t0"]
        self.assertEqual(m["horizons"]["10"]["proportion_bounds"], [.5, 1])
        self.assertEqual(report["pairs"]["first"]["observed_pairs"], 0)
        self.assertEqual(report["pairs"]["after_retries"]["observed_pairs"], 1)
        self.assertEqual(report["cells"]["P1/long"]["launched"], 0)

    def test_multiple_sensors_one_instance(self):
        t = task("grace0")
        a = attempt(t, "failed", "a")
        r = replay(a)
        r["reappearances"] = [episode(v) for v in ("api", "cri", "linux")]
        r["observers"].update(replacement_cids=["id1"], replacement_uids=["new"])
        out = audit({"main": [t]}, [a], [r])
        self.assertEqual(len(out["episodes"]), 3)
        self.assertEqual(out["cells"]["P4/grace0"]["new_cid_count"], 1)
        self.assertEqual(out["cells"]["P4/grace0"]["any_stream_negative_then_positive"], 0)
        cri, linux = out["episodes"][1:]
        self.assertEqual(cri["start_vs_initial_end"], "after")
        self.assertEqual(cri["duration_after_api_confirmation_s"], [1, 3])
        self.assertIsNone(linux["duration_s"])
        self.assertEqual(linux["span_min_s"], 1)

    def test_censoring_and_followup(self):
        a = attempt(task("extra", True), "censored", "a")
        r = replay(a, long=True)
        self.assertTrue(followup(r)["covered_60_s"])
        r["observers"]["stats"]["1"]["unknown"] = 1
        self.assertFalse(followup(r)["covered_60_s"])
        r["reappearances"] = [dict(episode("linux"), cessation_ns=None,
                                   duration_ns=None, cessation_minus_t0_ns=None, censored=True)]
        self.assertIsNone(next(episodes(r))["duration_after_api_confirmation_s"])

    def test_bad_chain(self):
        t = task("grace0")
        with self.assertRaises(ValueError):
            audit({"main": [t]}, [attempt(t, "invalid", "orphan", "unknown")], [])
