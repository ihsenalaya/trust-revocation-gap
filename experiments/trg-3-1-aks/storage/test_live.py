# SPDX-License-Identifier: Apache-2.0
"""Synthetic CSI and watchdog checks on RAM. No credentials, real PVC or API."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import monitor as mon
from azure_probe import memory_root
import test_storage
import render
from safety import GIB


class TestAdapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=memory_root())
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for folder in ("metrics", "telemetry", "incidents"):
            (self.root / folder).mkdir()
        fake = test_storage.TestSafety()
        fake.setUp()
        self.inputs = (fake.sc, fake.pvc, fake.pv)
        self.values = dict(total=126*GIB, used=80*GIB, inodes=2000, used_inodes=50)
        self.env = dict(TRG_CLAIM="trg-buffer", TRG_LARGEST_BYTES=str(GIB), TRG_PEAK_BPS="1024",
                        TRG_GIB="128", TRG_APPROVED_MAX_GIB="256")
        for p in (patch.dict(os.environ, self.env, clear=True), patch.object(mon, "ROOT", self.root),
                  patch.object(mon, "topology", return_value=self.inputs), patch.object(mon, "usage", return_value=self.values),
                  patch.object(mon, "node_pressure", return_value=(0, 3))):
            p.start()
            self.addCleanup(p.stop)

    def test_extend_and_postcheck(self):
        _, claim, pv = self.inputs
        mon.replace_state("block.json", {"test": True})
        with patch.object(mon, "kube") as api:
            self.assertEqual(mon.status()["mode"], "defer")
            api.assert_not_called()
        mon.replace_state("block.json", {})

        def grow(endpoint, ops):
            self.assertTrue(endpoint.endswith("/persistentvolumeclaims/trg-buffer"))
            claim["spec"]["resources"]["requests"]["storage"] = ops[-1]["value"]
            return claim

        with patch.object(mon, "kube", side_effect=grow) as api:
            self.assertEqual(mon.status()["resize_requested_gib"], 256)
            api.assert_called_once()
            with self.assertRaises(mon.Fault):
                mon.status()
            self.assertTrue(mon.state("resize.json"))
            for cap in (claim["status"], pv["spec"]):
                cap["capacity"]["storage"] = "256Gi"
            with self.assertRaises(mon.Fault):
                mon.status()
            self.values.update(total=251*GIB)
            with patch.object(mon, "io_check", side_effect=OSError):
                with self.assertRaises(OSError):
                    mon.status()
            self.assertTrue(mon.state("resize.json"))
            grown = mon.status()
            self.assertEqual(grown["expanded_gib"], 256)
            self.assertGreater(grown["flush_read_ns"], 0)
            self.assertFalse(mon.state("resize.json"))
            api.assert_called_once()

    def test_capacity_interrupt_precedes_network(self):
        mon.replace_state("active.json", {"ids": {"unit": "a"}})
        self.values.update(used=96*GIB)
        high = mon.status()
        self.assertTrue(high["urgent"] and high["hold_next"])
        self.assertFalse(mon.state("stop.json"))
        self.values.update(used=110*GIB)
        with patch.object(mon, "topology", side_effect=AssertionError):
            self.assertTrue(mon.status()["interrupt"])
        self.assertEqual(mon.state("stop.json")["reason"], "capacity")
        self.assertEqual(len(list((self.root / "incidents").glob("*.json"))), 1)

    def test_budget_and_render(self):
        cfg = dict(self.env, TRG_PRIMARY="acctalpha", TRG_SECONDARY="acctbeta", TRG_CAMPAIGN="demo",
                   TRG_IMAGE="registry.invalid/trg@sha256:" + "a"*64, TRG_PLAN_SHA256="f"*64,
                   AZURE_TENANT_ID="00000000-0000-0000-0000-000000000001",
                   AZURE_CLIENT_ID="00000000-0000-0000-0000-000000000002")
        for kind in ("deployment", "volume", "reserve", "expand-rbac", "job"):
            self.assertNotIn("$", render.render(kind, cfg))
        with self.assertRaises(mon.Fault):
            render.render("expand-rbac", dict(cfg, TRG_APPROVED_MAX_GIB="0"))
        with self.assertRaises(mon.Fault):
            render.render("volume", dict(cfg, TRG_GIB="64"))
        with self.assertRaises(mon.Fault):
            render.render("deployment", dict(cfg, TRG_IMAGE="registry.invalid/trg:latest"))


if __name__ == "__main__":
    unittest.main()
