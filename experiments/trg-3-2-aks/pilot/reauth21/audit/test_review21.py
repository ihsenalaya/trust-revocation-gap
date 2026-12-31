"""Offline negative controls only. Never creates a run, credentials or result files."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import review21 as r


def pair():
    target = dict(uid="dummy", node="local")
    binding = dict(run="fixture", image="image", workload_uid="test", assessment_uid="test")
    plan = dict(binding, peers={"target": target})
    events = {}
    for seq, gen in ((1, 5), (2, 5), (3, 6), (4, 6)):
        events[seq] = dict(binding, seq=seq, session="test", generation=gen, record_sha256=str(gen),
                           pod_uid="dummy", boot_id="lab", node="local", cgroup_id=1,
                           app_cgroup_id=2, allow=True, applied=True, reason="trusted",
                           expired=False, pending=False, boot_ns=1, decided_at_ns=2,
                           deadline_boot_ns=600, expires_at_ns=650)
    frame = dict(src="client", dst="target", mode="persistent", seq=30, nonce="n")
    old = dict(g=5, r="5", s=1, t=30, v=True)
    cur = dict(g=6, r="6", s=3, t=30, v=True)
    comparison = dict(frame=frame, old=old, current=cur)
    current = dict(grant=4, check=33, done=34, boot=36, utc=39, before=2, after=3, reason="accepted")
    issued = dict(comparison, boot=32, utc=35)
    checked = dict(comparison, **current, previous=2, after_old=2, old_reason="stale_generation",
                   duplicate=False, old_duplicate=False)
    ev = dict(attempt=dict(message=frame, begin=dict(lo=30)),
              app_issue=dict(op=cur, livegen_issue=issued),
              app_result=dict(current, op=cur, livegen_result=checked))
    row = dict.fromkeys(r.EXTRA)
    row.update(received=1, age_ns=3, current_eligible=1, boundary=0, executed=1, accepted=1)
    return ev, dict(old, t=20), events, plan, row


class ReplayTests(unittest.TestCase):
    def test_pinned_reader_on_both_parent_csvs(self):
        for trial, pin in r.ARCHIVES.items():
            import compare
            dest, _, _, _ = compare.trial(trial-2)
            self.assertEqual(r.base.load(dest / "result.json")["archive"], pin)

    def test_boot_domains_and_worker_assignments(self):
        old = dict(nodes=['a','b'],boots=['x','y'],node_uids=['01','02'])
        new = dict(nodes=['c','d'],boots=['t','u'],node_uids=['03','04'])
        keys = dict(cluster_uid='c', namespace_uid='n', system_uid='s', controls_uid='w')
        for n in (21,22):
            def ordered(inv):
                return dict(keys, **{k:v[::1 if n==21 else -1] for k,v in inv.items()})
            w = dict(old=old,current=new,amendment='reauth21-workers/v2',
                     current_providers=['c','d'],vmss_sha256='0'*64)
            r.transition(w,n,ordered(old),ordered(new))
            for k in ('boots','node_uids','nodes','system_uid'):
                with self.assertRaises(ValueError):
                    r.transition(w,n,ordered(old),dict(ordered(new),**{k:['z','q']}))
            with self.assertRaises(ValueError):
                r.transition(dict(w,current=old),n,ordered(old),ordered(old))
            for invalid in (dict(w,amendment=None),dict(w,current_providers=['c','c']),
                            dict(w,vmss_sha256=None),dict(w,current=dict(new,nodes=['a','d']))):
                with self.assertRaises((ValueError,TypeError)):
                    r.transition(invalid,n,ordered(old),ordered(new))


    def test_four_receipts_two_operations(self):
        args = pair()
        r.challenge(*args)
        row = args[-1]
        self.assertEqual(r.verdict(row), "PASS")
        self.assertEqual((row["old_grant"], row["gate_boot_margin_ns"]), (2, 564))
        self.assertEqual((row["old_executed"], row["executed"]), (0, 1))

    def test_expired_on_any_one_clock_cannot_qualify(self):
        for key, end in (("deadline_boot_ns", 36), ("expires_at_ns", 39)):
            for seq in range(1, 5):
                args = pair()
                args[2][seq][key] = end
                r.challenge(*args)
                self.assertEqual(r.verdict(args[-1]), "INCONCLUSIVE")

    def test_age_and_uncertainty(self):
        args = pair()
        r.challenge(*args)
        row = args[-1]
        self.assertEqual(r.verdict(dict(row, age_ns=r.base.LIMIT)), "INCONCLUSIVE")
        self.assertEqual(r.verdict(dict(row, boundary=1)), "INCONCLUSIVE")
        self.assertEqual(r.verdict(dict(row, old_duplicate=1)), "FAIL")
        self.assertEqual(r.verdict(dict(row, received=0)), "INCONCLUSIVE")
        self.assertEqual(r.verdict(None), "NOT_RUN")

    def test_bad_predecessor_and_binding(self):
        for key, altered in (("cgroup_id", 9), ("boot_id", "other"), ("record_sha256", "6"),
                             ("generation", 1), ("pending", True), ("pod_uid", "other")):
            args = pair()
            args[2][2][key] = altered
            with self.assertRaises(ValueError):
                r.challenge(*args)
        args = pair()
        args[1]["s"] = 2
        with self.assertRaises(ValueError):
            r.challenge(*args)

    def test_wrong_nonce_or_time(self):
        args = pair()
        gate = args[0]["app_result"]["livegen_result"]
        gate["frame"] = dict(gate["frame"], nonce="other")
        with self.assertRaises(ValueError):
            r.challenge(*args)
        args = pair()
        args[0]["app_issue"]["op"]["t"] += 1
        with self.assertRaises(ValueError):
            r.challenge(*args)

    def test_counterexample_is_retained(self):
        args = pair()
        op = args[0]["app_result"]
        op["after"] = 4
        op["livegen_result"].update(old_reason="accepted", after_old=3, after=4)
        self.assertTrue(r.increments(op, 2))
        r.challenge(*args)
        self.assertEqual(r.verdict(args[-1]), "FAIL")
        self.assertEqual(args[-1]["old_executed"], 1)
        op["after"] += 1
        self.assertFalse(r.increments(op, 2))

    def test_wrong_ack_count(self):
        def event(kind, seq, **data):
            message = dict(src="target", dst="client", mode="persistent", seq=seq, connection=0)
            return dict(kind=kind, data=dict(data, message=message))
        log = [event("attempt", 0, recovery=dict(old=0)), event("sent", 0),
               event("attempt", 1, recovery=dict(old=1)), event("reply", 0),
               event("attempt", 2, recovery=dict(old=0))]
        r.check_pending(log)
        with self.assertRaises(ValueError):
            r.check_pending(log[:3] + log[4:])

    def test_projection_rejects_unspecified_fields(self):
        extra = dict(state=1, outq=0, unacked=0, notsent=0, total_retrans=0,
                     rto_us=1, backoff=0, extra="ignored-by-no-one")
        route = dict(lane=1, grant=1, allow=True, generation=5, old=0, tcp=extra)
        with self.assertRaisesRegex(ValueError, "TCP_INFO"):
            r.check_route(1, route, {}, pair()[2])

    def test_two_sockets_and_return(self):
        state = {}
        marks = pair()[2]
        tcp = dict(state=1, outq=0, unacked=0, notsent=0, total_retrans=1, rto_us=2, backoff=0)
        def select(q, lane, grant, allow, g, old, token=None):
            note = dict(lane=lane, grant=grant, allow=allow, generation=g, old=old, tcp=tcp if q else None)
            ev = dict(attempt=dict(message=dict(connection=lane)),
                      received=dict(server_token=lane if token is None else token, remote_port=10+lane))
            if q < 2:
                ev["connect"] = dict(local_port=10+lane)
            row = dict(seq=q)
            r.lane_proof(ev, note, state, marks, row)
            self.assertEqual(row["server_lane"], lane)
        select(0, 0, 1, True, 5, 0)
        select(1, 1, 1, True, 5, 0)
        select(2, 0, 2, False, 5, 0)
        select(3, 1, 4, True, 6, 1)
        select(4, 1, 4, True, 6, 1)
        select(5, 0, 4, True, 6, 0)
        with self.assertRaises(ValueError):
            select(6, 0, 4, True, 6, 0, token=7)
        with self.assertRaises(ValueError):
            select(7, 1, 4, True, 6, 0)


if __name__ == "__main__":
    unittest.main()
