# SPDX-License-Identifier: Apache-2.0
"""Azure Linux test job only. No tokens or network required."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blob
from azure_probe import exercise, memory_root
from collector import Attempt, decode, expectation, scope, sha, verify
from safety import CLASS, DRIVER, GIB, NS, change_request, mounted, policy, tier


class Memory:
    def __init__(self):
        self.items = {}
        self.seq = 0

    def transfer(self, key):
        return self.items[key]

    def get(self, key):
        if key not in self.items:
            raise blob.Fault("missing")
        return self.items[key][0]

    def put(self, key, data):
        if key in self.items:
            return False
        self.seq += 1
        self.items[key] = (data, self.seq)
        return True

    def compare_and_set(self, key, version, data):
        blob.check(self.items[key][1] == version, "stale_state")
        self.seq += 1
        self.items[key] = (data, self.seq)
        return self.seq


class TestLedger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=memory_root())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ids = scope("campaign", "v1", "b01", "trial", "a01")
        self.peers = (Memory(), Memory(), Memory())

    def open(self):
        return Attempt(self.root, self.ids, self.peers)

    def test_synthetic_challenges(self):
        result = {"checks": []}
        exercise(self.root, self.ids, self.peers, result)
        self.assertEqual(len(result["checks"]), 9)
        self.assertEqual(result["stream"]["count"], 3)
        self.assertTrue(result["restoration_only_from_b"])

    def test_corruption_after_commit_and_no_substitution(self):
        with self.open() as t:
            t.add(1, b"alpha")
            t.add(2, b"beta")
            exp = expectation(2, 9, sha(b"alphabeta"))
            pin = t.seal(exp)
            p = t.prefix
        first, second, _ = self.peers
        first.items[p + "/journal/00000002.json"] = first.items[p + "/journal/00000001.json"]
        with self.assertRaises(blob.Fault):
            verify(first, self.ids, pin)
        self.assertEqual(verify(second, self.ids, pin), exp)
        with self.assertRaises(blob.Fault):
            verify(second, self.ids, "a" * 64)

    def test_orphan_after_interrupted_journal(self):
        with self.open() as t:
            with patch.object(t, "_journal", side_effect=InterruptedError):
                with self.assertRaises(InterruptedError):
                    t.add(1, b"payload")
        with self.open() as t:
            self.assertEqual(t.count, 1)
            self.assertFalse(t.add(1, b"payload"))
            with self.assertRaises(blob.Fault):
                t.add(3, b"wrong")
            t.seal(expectation(1, 7, sha(b"payload")))

    def test_release_and_wrong_expected_digest(self):
        with self.open() as t:
            t.add(1, b"A")
            with self.assertRaises(blob.Fault):
                t.seal(expectation(1, 1, sha(b"B")))
            self.assertFalse((t.root / "manifest.json").exists())
            for peer in self.peers[:2]:
                self.assertNotIn(t.prefix + "/manifest.json", peer.items)
                self.assertIn(t.prefix + "/segments/00000001.gz", peer.items)
            t.seal(expectation(1, 1, sha(b"A")))
        with self.open() as t:
            with self.assertRaises(blob.Fault):
                t.add(2, b"B")

    def test_local_damage_and_traversal(self):
        with self.assertRaises(blob.Fault):
            scope("c", "v", "../../unsafe", "t", "a")
        with self.open() as t:
            t.add(1, b"A")
            target = t.queue / "00000001.gz"
            target.write_bytes(b"corrupt")
            with self.assertRaises(blob.Fault):
                t.flush()
            self.assertTrue(target.exists())


class TestREST(unittest.TestCase):
    def test_encryption_and_conditional_writes(self):
        class Token:
            def bearer(self):
                return "Bearer example"
        r = blob.Replica("testing", "evidence", Token())
        headers = {"etag": '"123"', "x-ms-request-id": "opaque"}
        with patch.object(blob, "raw", return_value=(201, headers, b"")) as raw:
            with self.assertRaisesRegex(blob.Fault, "sse_unconfirmed"):
                r.put("trial", b"x")
            self.assertEqual(raw.call_args.args[4]["If-None-Match"], "*")
            self.assertNotIn("If-Match", raw.call_args.args[4])
            with self.assertRaisesRegex(blob.Fault, "state_only"):
                r.compare_and_set("trial", '"123"', b"b")
        with patch.object(blob, "raw", return_value=(200, headers, b"x")):
            with self.assertRaisesRegex(blob.Fault, "sse_unconfirmed"):
                r.get("trial")
        with patch.object(blob, "raw", return_value=(307, {}, b"")) as raw:
            with self.assertRaisesRegex(blob.Fault, "blob_status"):
                r.get("trial")
            self.assertEqual(raw.call_count, 1)

    def test_identity_fail_closed(self):
        with patch.dict(os.environ, {"AZURE_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
                                     "IDENTITY_ENDPOINT": "http://203.0.113.1/identity",
                                     "IDENTITY_HEADER": "test"}, clear=True):
            with patch.object(blob, "raw") as raw, self.assertRaisesRegex(blob.Fault, "aca_address"):
                blob.Identity("aca").bearer()
            raw.assert_not_called()
            with patch.object(blob, "raw") as raw, self.assertRaisesRegex(blob.Fault, "tenant_id"):
                blob.Identity("wi").bearer()
            raw.assert_not_called()

class TestSafety(unittest.TestCase):
    def setUp(self):
        self.sc = dict(metadata=dict(name=CLASS), provisioner=DRIVER, parameters=dict(skuName="StandardSSD_LRS"),
                       reclaimPolicy="Retain", allowVolumeExpansion=True, volumeBindingMode="WaitForFirstConsumer")
        self.pvc = dict(metadata=dict(name="trg-buffer", namespace=NS, uid="pvc", resourceVersion="4"),
                        spec=dict(storageClassName=CLASS, accessModes=["ReadWriteOnce"], volumeMode="Filesystem",
                                  volumeName="volume", resources=dict(requests=dict(storage="128Gi"))),
                        status=dict(phase="Bound", capacity=dict(storage="128Gi")))
        self.pv = dict(metadata=dict(name="volume"), status=dict(phase="Bound"),
                       spec=dict(claimRef=dict(namespace=NS, name="trg-buffer", uid="pvc"),
                                 persistentVolumeReclaimPolicy="Retain", storageClassName=CLASS,
                                 accessModes=["ReadWriteOnce"], volumeMode="Filesystem",
                                 capacity=dict(storage="128Gi"), csi=dict(driver=DRIVER, volumeHandle="disk")))

    def choose(self, percent, **opts):
        config = dict(active=False, pressure=False, healthy=True, budget_gib=256, current_gib=128)
        return policy(128 * GIB * percent // 100 + 1, 128 * GIB, 10, 100,
                      10, 1000, GIB, **dict(config, **opts))

    def test_sizing_thresholds(self):
        self.assertEqual(tier(1, 1), 128)
        self.assertEqual(tier(70 * GIB, 1), 256)
        self.assertEqual(self.choose(59)["mode"], "continue")
        self.assertEqual(self.choose(60)["mode"], "resize")
        self.assertEqual(self.choose(60, active=True)["mode"], "defer")
        self.assertEqual(self.choose(60, budget_gib=0)["mode"], "standby")
        choice = self.choose(75, active=True)
        self.assertTrue(choice["hold_next"] and choice["urgent"] and not choice["interrupt"])
        self.assertTrue(self.choose(85, active=True)["interrupt"])
        self.assertEqual(self.choose(1, pressure=True)["mode"], "hold")
        self.assertEqual(self.choose(1, healthy=False)["mode"], "hold")

    def test_resize_observation(self):
        proposal = self.choose(60)
        for active, budget in ((True, 256), (False, 128)):
            with self.assertRaises(blob.Fault):
                change_request(self.sc, self.pvc, proposal, budget, active=active)
        ops = change_request(self.sc, self.pvc, proposal, 256, active=False)
        self.assertEqual([o["value"] for o in ops], ["pvc", "4", "128Gi", "256Gi"])
        old = 126 * GIB
        mounted(self.pvc, self.pv, dict(total=old))
        self.pvc["spec"]["resources"]["requests"]["storage"] = ops[-1]["value"]
        with self.assertRaises(blob.Fault):
            mounted(self.pvc, self.pv, dict(total=old), previous_size=old)
        self.pvc["status"]["capacity"]["storage"] = "256Gi"
        self.pv["spec"]["capacity"]["storage"] = "256Gi"
        with self.assertRaises(blob.Fault):
            mounted(self.pvc, self.pv, dict(total=old), previous_size=old)
        self.assertEqual(mounted(self.pvc, self.pv, dict(total=251*GIB), previous_size=old), 256*GIB)
        self.pv["spec"]["claimRef"]["uid"] = "other"
        with self.assertRaises(blob.Fault):
            mounted(self.pvc, self.pv, dict(total=251*GIB))


if __name__ == "__main__":
    unittest.main()
