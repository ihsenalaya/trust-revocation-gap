#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""All clients used by this test are in memory. No kubeconfig or network."""
from copy import deepcopy
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render as r
import window as w


def uid(n):
    return "10000000-0000-0000-0000-%012d" % n


def lock():
    ids = {ns: uid(i) for i, ns in enumerate(["kube-system", r.SYSTEM, r.OPS, "trg31-bg"], 1)}
    targets = {c: dict(configUID=uid(i), deploymentUID=uid(i+10),
                digest=r.FIXED.get(c, "b"*64), specSHA256="c"*64) for i, c in enumerate(r.TARGETS, 10)}
    targets["controller"].update(planUID=uid(80), planSHA256="d"*64)
    return r.validate(dict(version=1, server="https://test.invalid.azmk8s.io:443", context="fixture", run="run-test",
                           registry="fixture.azurecr.io", revision="a"*40, targets=targets, namespaces=ids))


def permit(settings):
    now = int(time.time())
    return dict(version=1, channel="green", block="blk-1", action="sync", phase="between", nonce=uid(300),
                sourceUID=uid(90), syncUID=uid(91), policyUID=uid(92), bindingUID=uid(93),
                lockSHA256=r.sha(settings), receiptSHA256=None, issued=now, until=now+200)


class Memory:
    def __init__(self):
        cfg = self.lock = lock()
        self.rows = {}
        self.actions = []
        self.failure = False
        for kind, body, n in zip((w.GIT, w.KS), r.declarations(cfg, "green"), (90, 91)):
            self.add(kind, body, uid(n))
        for kind, body, n in zip((w.POLICY, w.BINDING), r.guard(cfg, "green"), (92, 93)):
            self.add(kind, body, uid(n))
        for obj in r.resources(["green"]):
            if obj["kind"] == "ConfigMap":
                self.add("configmap", obj, cfg["targets"]["green"]["configUID"])
        spec = dict(replicas=0, template={"spec": {"serviceAccountName": "green",
                   "containers": [{"name": "controller", "image": r.image(cfg, "green")}]}})
        cfg["targets"]["green"]["specSHA256"] = r.sha(spec)
        d = r.obj("apps/v1", "Deployment", "green", "trg31-bg", spec=spec)
        d["metadata"]["labels"] = {r.LABEL: "green"}
        self.add("deployment", d, cfg["targets"]["green"]["deploymentUID"])
        self.p = permit(cfg)
        self.flow = w.Workflow(self, cfg, self.p)

    def verify(self):
        pass

    def add(self, kind, row, identity):
        row["metadata"].update(uid=identity, resourceVersion="1", generation=1)
        row["status"] = {"observedGeneration": 1}
        self.rows[kind] = row

    def get(self, kind, name, ns):
        row = self.rows[kind]
        if (row["metadata"]["name"], row["metadata"].get("namespace")) != (name, ns):
            raise ValueError("unapproved API request")
        return deepcopy(row)

    def patch(self, kind, before, ops):
        row = self.rows[kind]
        if before != row:
            raise ValueError("stale RV")
        md, spec, status = row["metadata"], row["spec"], row["status"]
        md["generation"] += 1
        md["resourceVersion"] = str(md["generation"])
        if kind == "deployment":
            if ops[-1] != dict(op="replace", path="/spec/replicas", value=1) or spec["replicas"] != 0:
                raise ValueError("unexpected patch")
            self.actions.append(("deployment", 1))
            status.update(observedGeneration=md["generation"], replicas=1, readyReplicas=1, availableReplicas=1, updatedReplicas=1)
            spec["replicas"] = 1
            return deepcopy(row)
        if kind not in (w.GIT, w.KS):
            raise ValueError("unexpected API write")
        spec["suspend"] = ops[-1]["value"]
        self.actions.append((kind, spec["suspend"]))
        if not spec["suspend"]:
            nonce = ops[1]["value"]
            md["annotations"][r.REQUEST] = nonce
            status.update(observedGeneration=md["generation"], lastHandledReconcileAt=nonce,
                          conditions=[dict(type="Ready", status="True", observedGeneration=md["generation"])])
            rev = r.BRANCH + "@sha1:" + self.lock["revision"]
            if kind == w.GIT:
                status.update(artifact=dict(revision=rev, digest="sha256:" + "d"*64))
            else:
                status.update(lastAttemptedRevision=rev, lastAppliedRevision=rev,
                              inventory=dict(entries=[dict(id=r.SYSTEM+"_"+r.pin("green")+"__ConfigMap", v="v1")]))
                cm = self.rows["configmap"]
                cm["data"] = r.intent(self.lock, "green")
                cm["metadata"]["labels"].update({r.KUS+"/name": r.identity("green"), r.KUS+"/namespace": r.OPS})
                if self.failure:
                    raise ValueError("injected partial failure")
        return deepcopy(row)

    def event(self, receipt):
        ticket = dict(self.p, nonce=uid(301), action="deploy", phase="event-green", receiptSHA256=r.sha(receipt))
        return w.Workflow(self, self.lock, ticket)


class RenderTests(unittest.TestCase):
    def test_components(self):
        objects = list(r.resources(["controller", "green"]))
        self.assertFalse(any(o["kind"] in ("Secret", "ClusterRole", "ClusterRoleBinding") for o in objects))
        dep = [o["spec"]["template"]["spec"]["containers"][0] for o in objects if o["kind"] == "Deployment"]
        self.assertEqual(len(dep), 2)
        for c in dep:
            self.assertRegex(c["image"], "@sha256:" + r.SHA + "$")
            self.assertIn("--watch-all-namespaces=false", c["args"])
        for obj in objects:
            if obj["kind"] == "Role":
                for rule in obj["rules"]:
                    self.assertFalse({"*", "secrets", "deployments", "services"} & set(rule["resources"]))
                    self.assertNotIn("*", rule["verbs"])
        for channel in r.TARGETS:
            name = r.identity(channel)
            role, = [o for o in objects if o["kind"] == "Role" and o["metadata"]["name"] == name]
            self.assertEqual(role["rules"], [r.rule("", ["configmaps"], "get patch", [r.pin(channel)])])

    def test_sources(self):
        cfg = lock()
        for channel in r.TARGETS:
            repo, ks = r.declarations(cfg, channel)
            self.assertEqual(repo["spec"]["url"], r.REPO)
            self.assertEqual(repo["spec"]["ref"], {"branch": r.BRANCH, "commit": cfg["revision"]})
            self.assertNotIn("secretRef", repo["spec"])
            self.assertTrue(repo["spec"]["suspend"] and ks["spec"]["suspend"])
            self.assertFalse(ks["spec"]["prune"] or ks["spec"]["force"])
            self.assertEqual(ks["spec"]["path"], "./"+r.PATH+channel)
            path = Path(__file__).resolve().parent / "manifests" / channel
            self.assertEqual({f.name for f in path.iterdir()}, {"pin.yaml", "kustomization.yaml"})
            txt = (path/"pin.yaml").read_text(encoding="utf-8")
            for key, value in ks["spec"]["postBuild"]["substitute"].items():
                txt = txt.replace("${"+key+"}", value)
            self.assertNotIn("${", txt)
            for key, value in r.intent(cfg, channel).items():
                self.assertIn("  " + key + ': "' + value + '"\n', txt)
            policy, binding = r.guard(cfg, channel)
            self.assertEqual(binding["spec"]["validationActions"], ["Deny"])
            expr = str(policy["spec"]["validations"])
            self.assertIn(cfg["targets"][channel]["configUID"], expr)
            self.assertIn(r.image(cfg, channel), expr)

    def test_reject(self):
        self.assertRaises(ValueError, r.crds, b"wrong release")
        cfg = lock()
        for key, value in [("registry", "reg.invalid"), ("server", "http://host"), ("revision", "main"), ("context", "--help")]:
            self.assertRaises(ValueError, r.validate, dict(cfg, **{key: value}))
        for key, value in [("digest", "e"*64), ("deploymentUID", cfg["targets"]["green"]["configUID"])]:
            obj = deepcopy(cfg)
            obj["targets"]["green"][key] = value
            self.assertRaises(ValueError, r.validate, obj)

    def test_approval(self):
        cfg = lock()
        p = permit(cfg)
        self.assertRaises(ValueError, w.permit, cfg, p, p["until"], "sync")
        self.assertRaises(ValueError, w.permit, cfg, dict(p, phase="event-green"), p["issued"], "sync")
        self.assertRaises(ValueError, w.permit, cfg, dict(p, channel="controller", action="deploy", phase="event-green",
                          receiptSHA256="d"*64), p["issued"], "deploy")
        self.assertRaises(ValueError, w.permit, cfg, dict(p, lockSHA256="e"*64), p["issued"], "sync")

    @patch("window.time.sleep")
    def test_sync_and_reconcile(self, _sleep):
        api = Memory()
        row = api.flow.sync()
        self.assertEqual(api.actions, [(w.GIT, False), (w.KS, False), (w.KS, True), (w.GIT, True)])
        api.flow.check(row)
        f = api.event(row)
        self.assertEqual(f.deploy(row)["generation"], 2)
        self.assertRaises(ValueError, f.deploy, row)
        self.assertEqual(api.actions.count(("deployment", 1)), 1)

    @patch("window.time.sleep")
    def test_missing_or_changed(self, _sleep):
        for kind in (w.GIT, w.KS, w.POLICY, w.BINDING, "configmap", "deployment"):
            api = Memory()
            api.rows[kind]["metadata"]["uid"] = uid(430)
            self.assertRaises(ValueError, api.flow.sync)
            self.assertFalse(api.actions)
        for what in ("spec", "pin", "revision", "suspend", "foreign", "block", "inventory"):
            api = Memory()
            row = api.flow.sync()
            if what == "spec":
                api.rows["deployment"]["spec"]["replicas"] = 2
            elif what == "pin":
                api.rows["configmap"]["data"]["image"] = "other"
            elif what == "revision":
                api.rows[w.GIT]["status"]["artifact"]["revision"] = "sha1:" + "d"*40
            elif what == "suspend":
                api.rows[w.KS]["spec"]["suspend"] = False
            elif what == "foreign":
                api.rows[w.GIT]["spec"]["secretRef"] = {"name": "other"}
            elif what == "block":
                row["block"] = "other"
            else:
                api.rows[w.KS]["status"]["inventory"]["entries"].append({})
            self.assertRaises(ValueError, api.event(row).deploy, row)
            self.assertNotIn(("deployment", 1), api.actions)

    def test_partial(self):
        api = Memory()
        api.failure = True
        self.assertRaises(ValueError, api.flow.sync)
        self.assertEqual(api.actions[-2:], [(w.KS, True), (w.GIT, True)])


if __name__ == "__main__":
    unittest.main()
