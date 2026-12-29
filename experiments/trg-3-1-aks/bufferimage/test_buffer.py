# SPDX-License-Identifier: Apache-2.0
"""RAM only. No actual workload, Kubernetes request, or storage allocation."""
from contextlib import ExitStack
from io import StringIO
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify as q
from qualify import GIB, mon, pod, receipt
from azure_probe import memory_root
import test_storage

ENV = dict(TRG_COMMIT="a"*40, TRG_GIT_SHA="a"*40, TRG_GIB="128", TRG_APPROVED_MAX_GIB="256",
           TRG_ACR="demoacr", TRG_IMAGE="demoacr.azurecr.io/trg/buffer@sha256:" + "d"*64,
           TRG_LARGEST_BYTES=str(GIB), TRG_PEAK_BPS="1024", TRG_CLAIM=pod.PVC,
           POD_UID="test-uid", POD_NAME=pod.NAME)


class Checks(unittest.TestCase):
    def test_rbac_and_boundaries(self):
        items = list(pod.role_objects(True))
        rules = [r for x in items for r in x.get("rules", [])]
        self.assertEqual(len(items), 5)
        writers = [r for r in rules if set(r["verbs"]) - {"get", "list"}]
        self.assertEqual(writers, [dict(apiGroups=[""], resources=["persistentvolumeclaims"],
                                        verbs=["get", "patch"], resourceNames=["trg-buffer"])])
        self.assertEqual(len(list(pod.role_objects(False))), 4)
        self.assertEqual(pod.pod(ENV)["spec"]["restartPolicy"], "Never")
        for changed in ({"TRG_GIB": "64"}, {"TRG_LARGEST_BYTES": str(80 * GIB)},
                        {"TRG_APPROVED_MAX_GIB": "512"}, {"TRG_IMAGE": "bad:latest"}, {"TRG_ACR": "other"}):
            with self.assertRaises(mon.Fault):
                pod.pod(dict(ENV, **changed))

    def test_replay_transition(self):
        # Exercise the actual policy, patch construction, monitor, stop markers
        # and arithmetic verifier, with synthetic capacity and no network.
        f = test_storage.TestSafety()
        f.setUp()
        f.pv["metadata"]["uid"] = "pv"
        f.sc["metadata"]["uid"] = "class"
        f.sc["parameters"].update(fsType="ext4", cachingMode="None")
        manifest = pod.pod(ENV)
        manifest["metadata"]["uid"] = ENV["POD_UID"]
        stats = dict(used=GIB, total=126*GIB, inodes=2000, used_inodes=10)
        issued = []

        def kube(path, ops=None):
            if ops is None:
                self.assertTrue(path.endswith("/pods/" + pod.NAME))
                return manifest
            self.assertTrue(path.endswith("/persistentvolumeclaims/" + pod.PVC))
            self.assertEqual([x["value"] for x in ops], ["pvc", "4", "128Gi", "256Gi"])
            issued.append(ops)
            f.pvc["spec"]["resources"]["requests"]["storage"] = "256Gi"
            f.pvc["status"]["capacity"]["storage"] = "256Gi"
            f.pv["spec"]["capacity"]["storage"] = "256Gi"
            stats.update(total=251*GIB)
            return f.pvc

        with ExitStack() as context:
            root = Path(context.enter_context(tempfile.TemporaryDirectory(dir=memory_root())))
            log = root / "qualification"
            for name in ("telemetry", "incidents", "metrics"):
                (root / name).mkdir()
            out = {"schema": "trg.aks.buffer/1", "start_utc_ns": 1}
            for p in (patch.dict(os.environ, ENV, clear=True), patch.object(q, "BASE", root),
                      patch.object(q, "LOG", log), patch.object(q, "STOP", log / "pressure"),
                      patch.object(mon, "ROOT", root), patch.object(mon, "environment"),
                      patch.object(mon, "topology", return_value=(f.sc, f.pvc, f.pv)),
                      patch.object(mon, "node_pressure", return_value=(0, 2)),
                      patch.object(mon, "usage", side_effect=lambda: dict(stats)),
                      patch.object(mon, "kube", side_effect=kube), patch.object(q.time, "sleep"),
                      patch.object(q.subprocess, "run", return_value=q.subprocess.CompletedProcess([], 0, b"persisted\n")),
                      patch.object(sys, "stdout", StringIO())):
                context.enter_context(p)
            q.perform(out)
            self.assertEqual(len(issued), 1)
            self.assertTrue(receipt.verify(out)["verified"])
            self.assertTrue(q.verify_stop()["producer_blocked"])
            with self.assertRaises(mon.Fault):
                q.perform({})
            for change in (dict(after_ids=out["before_ids"][::-1]), dict(passed=False),
                           dict(after=out["before"]), dict(reader_process=False),
                           dict(pressure=dict(out["pressure"], used_injected=GIB))):
                with self.assertRaises(ValueError):
                    receipt.verify(dict(out, **change))
            self.assertEqual(len(issued), 1)


if __name__ == "__main__":
    unittest.main()
