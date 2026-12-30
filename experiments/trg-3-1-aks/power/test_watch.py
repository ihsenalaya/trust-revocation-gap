# SPDX-License-Identifier: Apache-2.0
"""Synthetic only. No CLI, network, token lookup, system writes or real time sleeps."""
import base64
from dataclasses import replace
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import watch as w

T = w.ts("2026-12-30T12:00:00Z")
UID = "sample-uid-1"


def gid(k):
    return str(k)*8 + "-1111-2222-3333-444444444444"


def sample(t=T, progress=0, seq=2, last=T, busy=True):
    return dict(schema="trg.aks.watchdog/1", campaign=w.CAMPAIGN, plan=w.PLAN, total=898,
                utcLimit=w.utc(T+4000), progress=progress, progressUTC=w.utc(last),
                updatedUTC=w.utc(t), leaseUTC=w.utc(t+(120 if busy else 600)), stop=False,
                phase="leased" if busy else "idle", seq=seq, epoch=1, owner="c"*64 if busy else None,
                active=None, batch=1 if busy else None, head=w.sha(str(seq).encode()))


def parameters():
    return dict(subscription=gid(1), tenant=gid(2), client=gid(3), principal=gid(4),
                campaign=w.CAMPAIGN, plan=w.PLAN, cluster_uid_sha256=w.key(UID),
                mode="watch", armed_at=w.utc(T), provisioning_until=w.utc(T+60),
                stop_at=w.utc(T+1800), initial_sha256=w.sha(w.pack(sample())), start_count=0, allowance=2)


def cluster(c, code="Running", provisioning="Succeeded", uid=UID):
    uai = c.root + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/trg31-aks-control"
    return dict(id=c.path, type=w.TYPE, name=w.AKS, location="francecentral",
                tags=dict(campaign=w.CAMPAIGN, owner="trg31-research", purpose="isolated-lab"),
                identity=dict(type="UserAssigned", userAssignedIdentities={uai: {}}),
                properties=dict(resourceUID=uid, powerState=dict(code=code),
                                nodeResourceGroup=w.GROUP+"-nodes", provisioningState=provisioning))


class Decisions(unittest.TestCase):
    def setUp(self):
        self.c = w.config(parameters())
        self.good = w.pack(sample())
        self.live = cluster(self.c)

    def test_exact_path(self):
        self.assertEqual(self.c.path, "/subscriptions/"+gid(1)+
            "/resourceGroups/rg-trg31aks-19d3b7b-261229/providers/Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b")
        self.assertTrue(self.c.guard.endswith("/userAssignedIdentities/uai-trg31-stop"))

    def test_arm_limits(self):
        for mutation in ({"mode": "start"}, {"plan": "f"*64}, {"armed_at": w.utc(T+90)},
                         {"initial_sha256": "0"*64}, {"subscription": "public"},
                         {"provisioning_until": w.utc(T+950)}, {"stop_at": w.utc(T+7201)},
                         {"allowance": 4}, {"start_count": False}, {"target": "other"}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                w.config({**parameters(), **mutation})

    def test_scope_and_incarnation(self):
        for change in (("id", self.c.path+"-other"), ("name", "other"), ("location", "other"),
                       ("type", "other"), ("tags.owner", "other"), ("tags.campaign", "other"),
                       ("tags.purpose", "other"), ("identity.type", "SystemAssigned"),
                       ("properties.nodeResourceGroup", "other"), ("properties.resourceUID", "other")):
            item = cluster(self.c)
            part = change[0].split(".")
            (item if len(part) == 1 else item[part[0]])[part[-1]] = change[1]
            with self.subTest(change=change):
                v = w.evaluate(self.c, w.State(), T, 200, item, None)
                self.assertEqual(v.kind, "fail")

    def test_creation_must_observe_absence(self):
        c = replace(self.c, uid="")
        self.assertEqual(w.evaluate(c, w.State(), T, 200, self.live, self.good).kind, "fail")
        v = w.evaluate(c, w.State(), T, 404, {}, self.good)
        self.assertTrue(v.state.seen_absent)
        v = w.evaluate(c, v.state, T+2, 200, cluster(c, None, "Creating"), self.good)
        self.assertEqual(v.reason, "PROVISIONING")
        self.assertEqual(v.state.uid, self.c.uid)
        v = w.evaluate(c, v.state, T+10, 200, cluster(c, uid="different"), None)
        self.assertEqual(v.reason, "INCARNATION_MISMATCH")

    def test_known_not_found(self):
        self.assertEqual(w.evaluate(self.c, w.State(), T, 404, {}, None).kind, "fail")

    def test_provisioning_bound_and_latch(self):
        body = cluster(self.c, None, "Starting")
        v = w.evaluate(self.c, w.State(), T, 200, body, None)
        self.assertEqual(v.reason, "PROVISIONING")
        self.assertEqual(v.state.cause, "LEASE_UNVERIFIED")
        v = w.evaluate(self.c, v.state, T+5, 200, self.live, self.good)
        self.assertEqual((v.kind, v.reason), ("post", "LEASE_UNVERIFIED"))
        v = w.evaluate(self.c, w.State(), self.c.startup, 200, body, self.good)
        self.assertEqual((v.kind, v.reason), ("post", "PROVISIONING_TIMEOUT"))

    def test_stopped_needs_second_get(self):
        body = cluster(self.c, "Stopped")
        v = w.evaluate(self.c, w.State(), T, 200, body, self.good)
        self.assertEqual(v.reason, "START_PENDING")
        v = w.evaluate(self.c, v.state, T+61, 200, body, self.good)
        self.assertEqual(v.reason, "CONFIRM_STOPPED")
        self.assertEqual(w.evaluate(self.c, v.state, T+66, 200, body, self.good).kind, "done")
        body["tags"]["owner"] = "alien"
        self.assertEqual(w.evaluate(self.c, v.state, T+66, 200, body, self.good).kind, "fail")

    def test_in_flight_stop_is_not_proof(self):
        v = w.evaluate(self.c, w.State(), T, 200, cluster(self.c, "Stopped", "Stopping"), self.good)
        self.assertEqual((v.kind, v.reason), ("wait", "STOPPING"))

    def test_initial_pin_and_invalid_document(self):
        for raw in (None, b"", b'{"a":1,"a":2}', self.good[:-1],
                    w.pack(dict(sample(), progress=True)), w.pack(sample(seq=3))):
            self.assertEqual(w.evaluate(self.c, w.State(), T, 200, self.live, raw).reason, "LEASE_UNVERIFIED")

    def test_stop_request(self):
        raw = w.pack(dict(sample(), stop=True, phase="stopped"))
        self.assertEqual(w.evaluate(self.c, w.State(), T, 200, self.live, raw).reason, "STOP_REQUESTED")

    def test_no_fake_advance(self):
        prior, status = w.lease(self.c, None, self.good, T)
        self.assertFalse(status)
        for obj in (sample(T+40, seq=2), sample(T+40, seq=3, last=T+40),
                    sample(T+40, seq=3, progress=1, last=T+40), dict(sample(T+40, seq=3), owner="d"*64),
                    dict(sample(T+40, seq=3), leaseUTC=w.utc(T+800)),
                    dict(sample(T+40, seq=3), head=prior.head), dict(sample(T+40, seq=3), total=900)):
            with self.assertRaises(ValueError):
                w.lease(self.c, prior, w.pack(obj), T+40)

    def test_claim_finish_and_batch(self):
        prior, _ = w.lease(self.c, None, self.good, T)
        active = dict(sample(t=T+10, seq=3), active=dict(campaign=w.CAMPAIGN, version="v1",
                      block="a", trial="b", attempt="a00000001-00000001"))
        claimed, _ = w.lease(self.c, prior, w.pack(active), T+10)
        v, result = w.lease(self.c, claimed, w.pack(sample(T+30, 1, 4, T+30)), T+30)
        self.assertFalse(result)
        self.assertEqual(v.when, T+30)
        next_active = dict(sample(T+40, 1, 5, T+30),
                           active=dict(active["active"], trial="c", attempt="a00000001-00000002"))
        claimed, _ = w.lease(self.c, v, w.pack(next_active), T+40)
        _, result = w.lease(self.c, claimed, w.pack(sample(T+45, 2, 6, T+45, False)), T+45)
        self.assertEqual(result, "BATCH_FINISHED")

    def test_unobserved_claim_cannot_buy_time(self):
        prior, _ = w.lease(self.c, None, self.good, T)
        with self.assertRaises(ValueError):
            w.lease(self.c, prior, w.pack(sample(T+55, 1, 4, T+55)), T+55)
        with self.assertRaises(ValueError):
            w.lease(self.c, prior, w.pack(sample(T+130, seq=5)), T+130)

    def test_uid_not_visible_during_creation(self):
        c = replace(self.c, uid="")
        v = w.evaluate(c, w.State(), T, 404, {}, self.good)
        item = cluster(c, None, "Creating", uid="")
        v = w.evaluate(c, v.state, T+10, 200, item, self.good)
        self.assertEqual(v.reason, "PENDING_UID")
        self.assertEqual(w.evaluate(c, v.state, T+65, 200, item, self.good).kind, "fail")

    def test_expiry_not_progress_drill(self):
        v = w.evaluate(self.c, w.State(), T+120, 200, self.live, self.good)
        self.assertEqual((v.kind, v.reason), ("post", "LEASE_EXPIRED"))
        self.assertIsNone(w.receipt(v.state, T+121))

    def test_rescue_no_permission_to_extend(self):
        c = replace(self.c, mode="rescue")
        v = w.evaluate(c, w.State(), T+15, 200, self.live)
        self.assertEqual(v.reason, "RESERVE")
        v = w.evaluate(c, v.state, c.cutoff, 200, self.live)
        self.assertEqual((v.kind, v.reason), ("post", "RESCUE"))

    def test_bad_clock(self):
        v = w.evaluate(self.c, w.State(), T, 200, self.live, self.good, clock_ok=False)
        self.assertEqual(v.reason, "CLOCK_UNCERTAIN")

    def test_post_backoff(self):
        v = w.evaluate(self.c, w.State(), T, 200, self.live, None)
        for status in (0, 401, 409, 429, 503):
            s = w.submitted(v.state, T, status, 40)
            self.assertEqual(w.evaluate(self.c, s, T+30, 200, self.live).kind, "wait")
            self.assertEqual(w.evaluate(self.c, s, T+40, 200, self.live).kind, "post")
        s = w.submitted(v.state, T, 403)
        self.assertTrue(s.post_forbidden)
        self.assertEqual(w.evaluate(self.c, s, T+60, 200, self.live).kind, "wait")

    def test_retry_after(self):
        self.assertEqual(w.retry_after({"retry-after":"77"}, T), 77)
        self.assertEqual(w.retry_after({"x-ms-retry-after-ms":"5501"}, T), 6)
        self.assertEqual(w.retry_after({"retry-after": w.email.utils.formatdate(T+60, usegmt=True)}, T), 60)


class Simulated:
    """In-memory ARM and Blob counterfactual, deterministic clock, no external calls."""
    def __init__(self, c, reply=202, lag=20):
        self.c, self.reply, self.lag = c, reply, lag
        self.t, self.drift = T, False
        self.posts, self.log = [], []

    def now(self):
        return self.t

    def pause(self, dt):
        self.t += dt

    def call(self, operation):
        if operation == "lease":
            return 200, w.pack(sample(self.t, seq=2+(self.t-T)//15)), 0
        if operation == "stop":
            self.posts.append(self.t)
            return self.reply, b"", 0
        if operation != "read":
            raise AssertionError("method")
        code = "Stopped" if self.posts and self.t-self.posts[0] >= self.lag else "Running"
        return 200, w.pack(cluster(self.c, code)), 0


class Adapter(unittest.TestCase):
    def setUp(self):
        self.c = w.config(parameters())

    def test_broker_must_be_local(self):
        self.assertEqual(w.broker("http://localhost:9000/identity", "test", w.AUDIENCE["arm"],
                                  self.c.client)[0], "127.0.0.1")
        for host in ("http://203.0.113.8/identity", "http://127.0.0.1/identity?query", "https://example.test/x"):
            with self.assertRaises(ValueError):
                w.broker(host, "test", w.AUDIENCE["arm"], self.c.client)

    def test_identity_confusion(self):
        def fake(**changes):
            c = self.c
            obj = dict(aud=w.AUDIENCE["arm"], tid=c.tenant, oid=c.principal,
                       appid=c.client, exp=T+600, xms_mirid=c.guard)
            token = base64.urlsafe_b64encode(w.pack({**obj, **changes})).decode().rstrip("=")
            return dict(access_token="synthetic."+token+".fixture", token_type="Bearer")
        self.assertEqual(w.check_token(self.c, "arm", fake(), T)[1], T+300)
        for change in (dict(oid=gid(7)), dict(appid=gid(8)), dict(exp=T+5),
                       dict(aud=w.AUDIENCE["blob"]), dict(xms_mirid=self.c.path)):
            with self.assertRaises(ValueError):
                w.check_token(self.c, "arm", fake(**change), T)

    def test_only_three_paths(self):
        # Even credential lookup and TLS are replaced. No sockets or requests are constructed.
        with mock.patch.object(w.ssl, "create_default_context") as ctx, \
             mock.patch.object(w.http.client, "HTTPSConnection") as conn, \
             mock.patch.object(w, "request", return_value=(403, {}, b"")) as request:
            io = w.Azure(self.c)
            io.token = lambda _: "synthetic"
            for op, method, path, host in (("lease", "GET", "/state/watchdog.json", w.BLOB),
                    ("read", "GET", self.c.path+w.API, w.ARM), ("stop", "POST", self.c.path+"/stop"+w.API, w.ARM)):
                self.assertEqual(io.call(op)[0], 403)
                self.assertEqual(request.call_args.args[1:3], (method, path))
                self.assertEqual(conn.call_args.args[0], host)
            self.assertEqual(io.call("start")[0], 0)
            self.assertEqual(request.call_count, 3)

    def test_heartbeat_cannot_extend_idle(self):
        io = Simulated(self.c)
        self.assertTrue(w.run(self.c, io, io.log.append))
        self.assertEqual(io.posts, [T+900])
        self.assertEqual(io.log[0]["event"], "READY")
        receipt = io.log[-1]["qualification"]
        self.assertEqual(receipt["reason"], "LOST_PROGRESS")
        self.assertEqual(receipt["last_progress_utc"], w.utc(T))
        self.assertTrue(receipt["verified"])

    def test_lost_ack_readback_no_receipt(self):
        io = Simulated(self.c, reply=0, lag=4)
        self.assertTrue(w.run(self.c, io, io.log.append))
        self.assertEqual(len(io.posts), 1)
        self.assertIsNone(io.log[-1]["qualification"])

    def test_long_stop_is_not_qualification(self):
        io = Simulated(self.c, lag=320)
        self.assertTrue(w.run(self.c, io, io.log.append))
        self.assertFalse(io.log[-1]["confirmed_in_300s"])
        self.assertIsNone(io.log[-1]["qualification"])

    def test_post_only_never_succeeds(self):
        for result in (200, 202, 204, 403, 409, 429, 503):
            io = Simulated(self.c, reply=result, lag=99999)
            self.assertFalse(w.run(self.c, io, io.log.append))
            self.assertLessEqual(len(io.posts), w.MAX_POSTS)
            self.assertEqual(io.log[-1]["event"], "STOP_UNCONFIRMED")

    def test_failed_get_no_post(self):
        for code in (0, 401, 403, 429, 500):
            io = Simulated(self.c)
            io.call = lambda operation: (code, b"", 30)
            self.assertFalse(w.run(self.c, io, io.log.append))
            self.assertEqual(io.posts, [])


if __name__ == "__main__":
    unittest.main()
