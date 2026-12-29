#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline tests of the exact mount consumed by the orchestrator."""
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render as r
import test_render as fixtures
import window as w
import workload


def inventory(action):
    row = dict(namespace="trg31-mount", assessment="assessment", workload="target",
               image="fixture.invalid/test@sha256:" + "f"*64, criticality="Medium",
               degradedSeconds=15, untrustedSeconds=60)
    p = dict(version=1, mode="native", action=action, strategy="PeriodicUniform", tauSeconds=3,
             budgetPerMinute=0, kubeQPS=40, kubeBurst=60, targets=[row])
    return (r.dump(p)+"\n").encode()


def setup(workers, backend, action, cilium):
    api = fixtures.Memory()
    lock = api.lock
    plan = inventory(action)
    cm, d = workload.objects(plan, lock["registry"], workers, backend, cilium)["items"]
    target = lock["targets"]["controller"]
    target["specSHA256"] = r.sha(d["spec"])
    target["planSHA256"] = hashlib.sha256(plan).hexdigest()
    api.add("configmap", cm, target["planUID"])
    api.add("deployment", d, target["deploymentUID"])
    p = dict(fixtures.permit(lock), channel="controller")
    return api, w.Workflow(api, r.validate(lock), p)


class WorkloadTests(unittest.TestCase):
    def test_controller_mount(self):
        for workers in (1, 2, 4, 8):
            for backend, action, cilium in (("B", "evict", "0"), ("C", "quarantine", "1"), ("B", "audit", "0")):
                with self.subTest(workers=workers, backend=backend, action=action):
                    api, flow = setup(workers, backend, action, cilium)
                    d = flow.prepared()
                    self.assertEqual(d["spec"]["replicas"], 0)
                    pod = d["spec"]["template"]["spec"]
                    app, = pod["containers"]
                    self.assertEqual(app["image"], r.image(api.lock, "controller"))
                    self.assertEqual(app["args"], ["--max-concurrent-reconciles="+str(workers)])
                    self.assertEqual(app["command"], ["/trg-controller"])
                    self.assertTrue(app["securityContext"]["readOnlyRootFilesystem"])
                    env = {i["name"]: i["value"] for i in app["env"]}
                    self.assertEqual(env, {"TRG31_BACKEND": backend, "TRG31_CILIUM": cilium,
                                         "TRG31_PLAN": "/etc/trg/plan.json"})
                    self.assertFalse(api.actions)

    def test_mount_drift(self):
        for change in ("rw", "path", "mount", "missing", "uid", "mutable", "hash", "active", "account", "digest"):
            with self.subTest(change=change):
                api, flow = setup(4, "B", "evict", "1")
                cm = api.rows["configmap"]
                spec = api.rows["deployment"]["spec"]
                pod = spec["template"]["spec"]
                app = pod["containers"][0]
                if change == "rw":
                    app["volumeMounts"][0]["readOnly"] = False
                elif change == "path":
                    app["volumeMounts"][0]["mountPath"] = "/other"
                elif change == "mount":
                    pod["volumes"][0]["configMap"]["name"] = "other"
                elif change == "missing":
                    app["env"] = []
                elif change == "uid":
                    cm["metadata"]["uid"] = fixtures.uid(301)
                elif change == "mutable":
                    cm["immutable"] = False
                elif change == "hash":
                    cm["data"]["plan.json"] += " "
                elif change == "active":
                    spec["replicas"] = 1
                elif change == "account":
                    pod["serviceAccountName"] = "default"
                elif change == "digest":
                    app["image"] = r.image(api.lock, "green")
                # Force the independent mount and identity checks, even if a
                # candidate spec was incorrectly approved by an operator.
                flow.target["specSHA256"] = r.sha(spec)
                self.assertRaises(ValueError, flow.prepared)
                self.assertFalse(api.actions)

    def test_render_reject(self):
        registry = "fixture.azurecr.io"
        for args in ((b'{"version":1,"version":2}', registry, 1, "B", "0"),
                     (inventory("audit"), registry, 1, "C", "0"),
                     (inventory("audit"), registry, 1, "B", "1"),
                     (inventory("evict"), "fixture.invalid", 1, "B", "0"),
                     (inventory("evict"), registry, 3, "B", "0")):
            self.assertRaises(ValueError, workload.objects, *args)


if __name__ == "__main__":
    unittest.main()
