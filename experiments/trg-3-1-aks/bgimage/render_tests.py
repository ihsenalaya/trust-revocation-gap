# SPDX-License-Identifier: Apache-2.0
"""Additional exact registry checks and fixtures for the Go guard."""
import json
import os
from pathlib import Path
import runpy
import sys
import unittest

root = Path(sys.argv.pop(1))
upstream = runpy.run_path(str(root/"deploy"/"test_render.py"))
render = upstream["render"]
fixture = upstream["fixture"]


class Acr(unittest.TestCase):
    def test_role_separation(self):
        c = fixture()
        for key in ("blue", "green", "gate", "bench", "agent", "control"):
            for bad in (c[key].replace("fixture.", "other."), c[key].replace("/trg/", "/lab/"),
                        c[key].split("@")[0]+"@sha256:"+"0"*64,
                        c[key].replace("@sha256:", ":wrong@sha256:")):
                with self.assertRaises(ValueError):
                    render(dict(c, **{key: bad}))
        with self.assertRaises(ValueError):
            render(dict(c, gate=c["control"].replace("bg-control@", "bg-gate@")))

    def test_stack(self):
        for arm in "RE":
            c = fixture(arm)
            docs = render(c)
            objects = upstream["audit"](c, docs)
            rows = {}
            for (kind, ns, name), obj in objects.items():
                if kind not in ("Deployment", "DaemonSet"):
                    continue
                spec = obj["spec"]["template"]["spec"]
                for ctr in spec["containers"] + spec.get("initContainers", []):
                    self.assertTrue(ctr["image"].startswith(os.environ["TRG_BG_REGISTRY"]+"/trg/"))
                    self.assertEqual(ctr["imagePullPolicy"], "IfNotPresent")
                if name in ("controller", "guard", "agent"):
                    env = upstream["values"](spec["containers"][0])
                    self.assertEqual(env["TRG_BG_REGISTRY"], os.environ["TRG_BG_REGISTRY"])
                    self.assertEqual(env["TRG31_GATE_IMAGE"], c["gate"])
                if name == "green":
                    self.assertEqual(obj["metadata"]["labels"]["trg31.io/gitops"], "green")
                if name in ("proxy", "backend", "blue", "green"):
                    rows[name] = spec
            self.assertEqual(len(rows), 4)
            (root/(arm+".json")).write_text(json.dumps(rows, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
