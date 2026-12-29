# SPDX-License-Identifier: Apache-2.0
import base64
import runpy
import unittest
from pathlib import Path

m = runpy.run_path(str(Path(__file__).with_name("render.py")))


def config():
    return dict(run="fixture", arm="R", blue=m["BLUE"], green=m["GREEN"],
                key=base64.b64encode(bytes(range(32))).decode(), guard_ca="Zml4dHVyZQ==",
                **{name: "fixture.invalid/" + name + "@sha256:" + digit * 64
                   for name, digit in zip(("control", "agent", "bench"), "abc")})


class TestRendering(unittest.TestCase):
    def test_scoped_rights(self):
        for arm in "RE":
            c = dict(config(), arm=arm)
            objects = m["render"](c)
            self.assertEqual(len(objects), 10)
            roles = {o["metadata"]["name"]: o["rules"] for o in objects if o["kind"] == "Role"}
            self.assertTrue(all(r["verbs"] == ["get"] for r in roles["trg31-guard"]))
            self.assertEqual([(r["verbs"][0], r["resources"][0]) for r in roles["trg31-controller"]
                              if r["verbs"] != ["get"]], [("update", "artifacttrustassessments/status"),
                                                           ("update", "configmaps"), ("create", "configmaps")])
            for role in roles["trg31-controller"]:
                if role["resources"] == ["configmaps"] and role["verbs"] == ["update"]:
                    self.assertNotIn("trg31-rule", role["resourceNames"])
            w = objects[-1]["webhooks"][0]
            self.assertEqual(w["namespaceSelector"]["matchLabels"], {"kubernetes.io/metadata.name": "trg31-bg"})
            self.assertEqual(w["failurePolicy"], "Fail")
            self.assertNotIn("objectSelector", w)
            self.assertIn("pods/ephemeralcontainers", w["rules"][0]["resources"])
            for o in objects:
                if o["kind"] == "Deployment":
                    spec = o["spec"]["template"]["spec"]
                    ctl = spec["containers"][0]
                    env = {i["name"]: i["value"] for i in ctl["env"]}
                    self.assertEqual(env["TRG_BG_BACKEND"], arm)
                    self.assertEqual(env["TRG31_GATE_IMAGE"], m["gate"](c)["image"])
                    self.assertEqual(ctl["imagePullPolicy"], "Never")
                    self.assertTrue(spec["automountServiceAccountToken"])
            self.assertEqual(m["gate"](c)["args"], ["gate"])

    def test_refusal(self):
        for changes in (dict(arm="X"), dict(key="YQ=="), dict(blue=m["GREEN"]), dict(green="repo:latest"),
                        dict(control=config()["agent"]), dict(bench="bench:latest"), dict(guard_ca="")):
            with self.assertRaises(ValueError):
                m["render"](dict(config(), **changes))


if __name__ == "__main__":
    unittest.main()
