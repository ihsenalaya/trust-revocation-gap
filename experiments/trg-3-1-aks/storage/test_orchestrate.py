# SPDX-License-Identifier: Apache-2.0
"""All storage operations below target process-local maps and temporary tmpfs."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestrate as o
from azure_probe import memory_root
from collector import Attempt, expectation, pack, sha
from test_storage import Memory

ACTOR = sha(b"actor1")
OTHER = sha(b"actor2")


def lines(parts=(1, 1, 1, 2)):
    result = []
    for i, t in enumerate(parts, 1):
        row = dict.fromkeys(o.FIELDS, "sample")
        row.update(id=f"u{i}", version="AKS-bg-R", bloc="B1", ordre=i, tranche=t)
        result.append(pack(row))
    return b"\n".join(result) + b"\n"


class State(Memory):
    def __init__(self):
        super().__init__()
        self.server_time = 1800000000

    def transfer(self, key):
        return self.items.get(key)


class TestLease(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=memory_root())
        self.addCleanup(self.tmp.cleanup)
        self.a, self.b, self.state = Memory(), Memory(), State()
        self.peers = (self.a, self.b, self.state)
        self.reg = o.Registry(self.peers, "probe", sha(lines()))
        self.initial = self.reg.init(lines(), o.z(self.state.server_time + 6000))

    def test_bad_plan_or_reinitialization(self):
        for parts in ((1, 1, 1, 1), (2,), (1, 3), (1, 2, 1)):
            data = lines(parts)
            with self.assertRaises(o.Fault):
                o.Plan(data, sha(data))
        with self.assertRaises(o.Fault):
            self.reg.init(lines(), self.initial["utcLimit"])
        with self.assertRaises(o.Fault):
            o.Registry(self.peers, "other", sha(lines())).current()

    def test_lease_fence(self):
        plan = self.reg.plan()
        old, etag, now = self.reg.current()
        self.reg.change("acquire", ACTOR)
        with self.assertRaises(o.Fault):
            self.reg.commit(plan, old, etag, dict(op="acquire", at=now, owner=OTHER, prev=old["head"]))
        with self.assertRaises(o.Fault):
            self.reg.change("claim", OTHER)
        w = self.reg.change("claim", ACTOR)
        with self.assertRaises(o.Fault):
            self.reg.change("claim", ACTOR)
        with self.assertRaises(o.Fault):
            self.reg.change("release", ACTOR)
        self.state.server_time += 60
        w2 = self.reg.change("heartbeat", ACTOR)
        self.assertGreater(w2["leaseUTC"], w["leaseUTC"])
        self.assertEqual(w["progressUTC"], w2["progressUTC"])
        self.assertEqual(self.reg.history(plan, False)[0], w2)

    def test_expiry_and_stop(self):
        self.reg.change("acquire", ACTOR)
        w = self.reg.change("claim", ACTOR)
        self.state.server_time += 121
        for op in ("heartbeat", "acquire", "claim", "release"):
            with self.assertRaises(o.Fault):
                self.reg.change(op, ACTOR)
        with self.assertRaises(o.Fault):
            self.reg.change("resume", OTHER, arm="2" * 64)
        self.reg.change("resume", OTHER, arm=sha(pack(w)))
        second = self.reg.change("claim", OTHER)
        self.assertNotEqual(second["active"], w["active"])
        self.assertEqual(second["progress"], 0)
        stopped = self.reg.change("stop", reason="budget")
        with self.assertRaises(o.Fault):
            self.reg.change("heartbeat", OTHER)
        with self.assertRaises(o.Fault):
            self.reg.change("acquire", ACTOR)
        self.assertEqual(self.reg.seal()["interrupted"], 1)
        self.assertEqual(stopped["phase"], "stopped")
        self.reg.change("resume", ACTOR, arm=sha(pack(stopped)))
        self.state.server_time += 6000
        with self.assertRaises(o.Fault):
            self.reg.change("resume", OTHER, arm=sha(pack(self.reg.current()[0])))

    def test_registry_progress_and_seal(self):
        for seq in range(1, 5):
            if seq in (1, 4):
                self.reg.change("acquire", ACTOR)
            w = self.reg.change("claim", ACTOR)
            ids = w["active"]
            with self.assertRaises(o.Fault):
                self.reg.change("finish", ACTOR, ids=ids, manifest="3" * 64, verdict="favorable")
            block = pack(ids)
            with Attempt(Path(self.tmp.name), ids, self.peers) as t:
                t.add(1, block)
                pin = t.seal(expectation(1, len(block), sha(block)))
            self.state.server_time += 5
            w = self.reg.change("finish", ACTOR, ids=ids, manifest=pin, verdict="defavorable")
            self.assertEqual(w["progress"], seq)
            if seq == 3:
                with self.assertRaises(o.Fault):
                    self.reg.change("claim", ACTOR)
                self.assertEqual(w["phase"], "idle")
        final = self.reg.seal()
        self.assertEqual(final["phase"], "closed")
        self.assertEqual(final["verdicts"], {"defavorable": 4})
        with self.assertRaises(o.Fault):
            self.reg.change("resume", ACTOR, arm=sha(pack(w)))
        self.b.items.pop(self.reg.event_key(1, self.initial["head"]))
        with self.assertRaises(o.Fault):
            self.reg.seal()


if __name__ == "__main__":
    unittest.main()
