"""Interoperability tests in RAM only. No account, ticket, deployment or clock needed."""
import gzip
import json
from pathlib import Path
import sys
import unittest

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here))
sys.path.insert(0, str(here.parent / "storage"))
import audit_seal as audit
import collector
import orchestrate as reg


class Memory:
    def __init__(self):
        self.items = {}
        self.server_time = 1800000000
        self.n = 0

    def transfer(self, key):
        return self.items.get(key)

    def get(self, key):
        return self.items[key][0]

    def put(self, key, data):
        if key in self.items:
            return False
        self.n += 1
        self.items[key] = (data, self.n)
        return True

    def compare_and_set(self, key, version, data):
        if self.items[key][1] != version:
            raise ValueError("race")
        self.n += 1
        self.items[key] = (data, self.n)


def plan():
    rows = []
    for i, arm in enumerate("ERRE", 1):
        block = (i+1)//2
        row = dict.fromkeys(reg.FIELDS, "test")
        row.update(id=f"u{i}", ordre=i, tranche=block, version="AKS-bg-"+arm,
                   bloc=f"bloc-{block}", stimulus={"arm":arm}, famille="bg_nominal", serie="bg")
        rows.append(collector.pack(row))
    return b"\n".join(rows)+b"\n"


class Seal(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.state = Memory(), Memory(), Memory()
        self.stores = self.a, self.b, self.state
        self.pin = collector.sha(plan())
        self.actor = "3"*64
        self.registry = reg.Registry(self.stores, "offline", self.pin)
        self.initial = self.registry.init(plan(), reg.z(self.state.server_time+3600))

    def verify(self, head):
        return audit.Archive(self.stores, "offline", self.pin, head).verify(audit.Opaque)

    def close_one(self, elapsed, status):
        w = self.registry.change("claim", self.actor)
        ids = w["active"]
        prefix = collector.path_for(ids)
        prev = collector.ZERO
        for seq, raw in enumerate((b"alpha", b"beta"), 1):
            payload = gzip.compress(raw, mtime=0)
            line = collector.pack(collector.record(ids, seq, prev, raw, payload))
            prev = collector.sha(line)
            for place in (self.a, self.b):
                place.put(prefix + f"/journal/{seq:08d}.json", line)
                place.put(prefix + f"/segments/{seq:08d}.gz", payload)
        info = collector.expectation(2, 9, collector.sha(b"alphabeta"))
        body = collector.manifest(ids, info, prev)
        for place in (self.a, self.b):
            place.put(prefix+"/manifest.json", body)
        self.state.put(prefix+"/commit.json", collector.pack(dict(
            schema=collector.SCHEMA, ids=ids, manifest_sha256=collector.sha(body), replicas=2)))
        self.state.server_time += elapsed
        return self.registry.change("finish", self.actor, ids=ids, verdict=status, manifest=collector.sha(body))

    def full(self):
        for i, elapsed in enumerate((3,1,1,5)):
            if i % 2 == 0:
                self.registry.change("acquire", self.actor)
            self.close_one(elapsed, ("favorable","defavorable","censure","invalide")[i])
        return self.registry.seal()["head"]

    def test_closed(self):
        archive = self.verify(self.full())
        output = audit.files(archive)
        summary = json.loads(output["resume.json"])
        self.assertEqual(summary["tranches_closes"], 2)
        self.assertEqual(summary["declares"]["recevable"], 3)
        self.assertEqual(summary["rejoues"]["recevable"], 0)
        self.assertEqual(summary["rejoues"]["inconclusif"], 4)
        one, two = audit.bootstrap(archive)
        self.assertEqual((one["delta_median_s"], two["delta_median_s"]), (3,3))
        self.assertEqual((one["p025_s"], one["p975_s"]), (2,4))

    def test_stop_and_resume(self):
        self.registry.change("acquire", self.actor)
        self.registry.change("claim", self.actor)
        stopped = self.registry.change("stop", reason="guard")
        old = self.registry.seal()["head"]
        summary = json.loads(audit.files(self.verify(old))["resume.json"])
        self.assertEqual(summary["ouvertes"], 1)
        self.assertEqual(summary["declares"]["restant"], 3)
        self.registry.change("resume", self.actor, arm=collector.sha(collector.pack(stopped)))
        self.close_one(3, "favorable")
        self.close_one(1, "favorable")
        self.registry.change("stop", reason="limit")
        archive = self.verify(self.registry.seal()["head"])
        self.assertEqual(len(archive.interrupted), 1)
        self.assertEqual([r["blocs_complets"] for r in audit.bootstrap(archive)], [1,0])
        with self.assertRaises(ValueError):
            self.verify(old)

    def test_tampering(self):
        head = self.full()
        for fragment in ("/events/", "/journal/", "/segments/", "/seals/", "/manifest.json"):
            key = next(k for k in self.b.items if fragment in k)
            previous = self.b.items[key]
            self.b.items[key] = (b"tamper", 0)
            with self.assertRaises(ValueError):
                self.verify(head)
            self.b.items[key] = previous
        key = next(k for k in self.state.items if k.endswith("/commit.json"))
        self.state.items[key] = (b"tamper", 0)
        with self.assertRaises(ValueError):
            self.verify(head)

    def test_no_seal(self):
        self.registry.change("acquire", self.actor)
        w = self.registry.change("stop", reason="limit")
        with self.assertRaises(KeyError):
            self.verify(w["head"])


if __name__ == "__main__":
    unittest.main()
