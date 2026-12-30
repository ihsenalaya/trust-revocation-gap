#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic controller audit, genuine ephemeral advisory signatures, in-memory Flux API."""
import base64
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import guard as g
import test_render as old

r, w, uid = g.r, g.w, old.uid


def stamp(sec):
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def metadata(name, identity, rv, labels=None):
    return dict(name=name, uid=identity, namespace=g.NS, resourceVersion=str(rv), labels=labels or {})


def cm(name, identity, rv, data, labels=None):
    return dict(apiVersion="v1", kind="ConfigMap", metadata=metadata(name, identity, rv, labels), data=data)


class Memory(old.Memory):
    def __init__(self, arm="K4"):
        super().__init__()
        self.now = int(time.time())+5
        with patch.object(w.time, "sleep"):
            self.receipt = self.flow.sync()
        self.ticket = self.event(self.receipt).p
        self.actions.clear()
        self.drift = False
        registry = self.lock["registry"]
        base = registry+"/trg/"
        ky = dict(run=self.lock["run"], registry=registry, arm=arm, port=8443, servicePort=443,
             publicKey="-----BEGIN PUBLIC KEY-----\nU1lOVEhFVElD\n-----END PUBLIC KEY-----",
             images=dict(blue=base+"ingress-nginx/controller@sha256:"+g.BLUE, green=r.image(self.lock,"green"),
                         proxy=base+"bg-bench@sha256:"+"c"*64, backend=base+"bg-bench@sha256:"+"c"*64,
                         gate=base+"bg-gate@sha256:"+"a"*64),
             binding=dict(blue=dict(uid=uid(40), workloadUID=uid(41), assessmentUID=uid(42), minGen=1),
                          green=dict(uid=uid(43), workloadUID=self.lock["targets"]["green"]["deploymentUID"],
                                     assessmentUID=uid(44), minGen=1)))
        self.cfg = dict(schema="trg.aks.green-link/1", lockSHA256=r.sha(self.lock), kyverno=ky,
                  drainAllowed=True, attestationSHA256="d"*64, controllerUID=uid(45), ruleUID=uid(46),
                  anchors=dict(blue=dict(uid=uid(47), serviceUID=uid(48), specHash="e"*64),
                               green=dict(uid=uid(49), serviceUID=uid(50), specHash="f"*64)))
        result = subprocess.run(["node", str(HERE/"fixture.cjs")], input=r.dump(dict(self.cfg, now=self.now)).encode(),
                                check=True, capture_output=True, timeout=5)
        generated = json.loads(result.stdout)
        self.proofs = generated["proofs"]
        self.cfg["signer"] = generated["signer"]
        self.cfg["policyUIDs"] = {}
        self.log = []
        self.view = dict(policies=generated["policies"], assessments={}, anchors={}, channels={})
        for i, policy in enumerate(self.view["policies"]):
            md = policy["metadata"]
            identity = uid(200+i)
            self.cfg["policyUIDs"][md["name"]] = identity
            md.update(uid=identity, resourceVersion="base", generation=1)
            policy["status"] = dict(conditions=[dict(type="Ready", status="True", observedGeneration=1)])
        self.seed = dict(count=0, head=r.sha(dict(config=self.cfg)))
        self.push("blue", 0)
        self.push("green", 0)

    def push(self, side, index, pending_only=False):
        advisory = self.proofs[index]
        rule = json.loads(base64.b64decode(advisory["Payload"]))
        k = self.cfg["kyverno"]
        b, a = k["binding"][side], self.cfg["anchors"][side]
        revoke = side == "blue" and rule["mode"] != "prepare"
        withdrawal = stamp(self.now-4) if revoke else ""
        end = stamp(self.now+10) if revoke else ""
        iso = rule["mode"] if revoke else "open"
        gen = rule["generation"]
        binding = dict(Backend=g.BACKENDS[k["arm"]], AssessmentUID=b["assessmentUID"], WorkloadUID=b["workloadUID"],
                Image=k["images"][side], SpecHash=a["specHash"], ServiceUID=a["serviceUID"],
                Run=self.lock["run"], RuleUID=self.cfg["ruleUID"], Side=side)
        rec = dict(Binding=binding, Generation=gen, Version=gen, Issued=rule["issuedAt"], Decided=rule["issuedAt"],
                   Expires=rule["expiresAt"], State="REVOKED" if revoke else "TRUSTED", Isolation=iso,
                   Withdrawn=withdrawal, DrainUntil=end, Proof=advisory)
        labels = g.labels(side,b)
        anchor = cm("trg31-anchor-"+side, a["uid"], "a"+str(index), dict(record=r.dump(rec)), labels)
        self.view["anchors"][side] = deepcopy(anchor)
        self.view["rule"] = cm(g.AUTHORITY, self.cfg["ruleUID"], gen,
                               dict(payload=advisory["Payload"], signature=advisory["Signature"]))
        assessment = dict(metadata=dict(metadata(side,b["assessmentUID"],gen), generation=1),
                 spec=dict(artifactRef=binding["Image"], workload=dict(kind="Deployment",name=side,namespace=g.NS)),
                 status=dict(trustState=rec["State"], observedGeneration=1,
                    conditions=[dict(type="TRG31Applied", status="True", observedGeneration=1,
                                     message="generation=%d operational=applied" % gen)]))
        self.view["assessments"][side] = assessment
        for op in (["pending"] if pending_only else ["pending","applied"]):
            j = len(self.log)+1
            name = "trg31-decision-"+side
            value = cm(name, b["uid"], j, g.projection(rec, op), labels)
            create = side not in self.view["channels"]
            audit = dict(stage="ResponseComplete",level="RequestResponse",verb="create" if create else "update",
                         user=dict(username=g.CONTROLLER,uid=self.cfg["controllerUID"]),
                         responseStatus=dict(code=201 if create else 200),
                         objectRef=dict(resource="configmaps", namespace=g.NS, name=name),
                         requestURI="/api/v1/namespaces/trg31-bg/configmaps"+("" if create else "/"+name),
                         auditID=uid(500+j), responseObject=value, requestReceivedTimestamp=rec["Decided"],
                         stageTimestamp=rec["Decided"])
            self.log.append(dict(side=side, anchor=deepcopy(anchor), audit=audit))
            self.view["channels"][side] = deepcopy(value)

    def withdraw(self):
        for side in g.SIDES:
            self.push(side,1)
        return self

    def get(self, kind, name, ns):
        if not hasattr(self, "view"):
            return super().get(kind,name,ns)
        if kind == "configmap" and ns == g.NS:
            if name == g.AUTHORITY:
                return deepcopy(self.view["rule"])
            for side in g.SIDES:
                if name == "trg31-anchor-"+side:
                    return deepcopy(self.view["anchors"][side])
                if name == "trg31-decision-"+side:
                    answer = deepcopy(self.view["channels"][side])
                    if self.drift and side == "green":
                        answer["metadata"]["resourceVersion"] = "changed"
                    return answer
            raise ValueError("foreign ConfigMap")
        if kind == "artifacttrustassessments.trust.trustgap.io" and ns == g.NS:
            return deepcopy(self.view["assessments"][name])
        if kind in ("imagevalidatingpolicies.policies.kyverno.io", "validatingpolicies.policies.kyverno.io",
                    "generatingpolicies.policies.kyverno.io") and ns is None:
            return deepcopy(next(o for o in self.view["policies"] if o["metadata"]["name"] == name))
        return super().get(kind,name,ns)

    def replay(self, prior=None):
        return g.replay(self.lock, self.cfg, self.log, self.view, self.seed if prior is None else prior)

    def deploy(self, tmp, checkpoint, approved=None):
        t = self.now * g.SECOND
        if approved is None:
            approved = dict(cfgSHA256=r.sha(self.cfg), checkpointSHA256=r.sha(checkpoint),
                            permitSHA256=r.sha(self.ticket))
        return g.deploy(self,self.lock,self.ticket,self.receipt,self.cfg,self.log,self.view,checkpoint,
                        lambda: (t,t+1000),tmp,approved)


class TestGreen(unittest.TestCase):
    def test_only_green_patch(self):
        for arm in ("K3","K4"):
            with self.subTest(arm=arm), tempfile.TemporaryDirectory() as tmp:
                m = Memory(arm).withdraw()
                _, head = m.replay()
                result = m.deploy(tmp,head)
                self.assertEqual(m.actions, [("deployment",1)])
                self.assertTrue(result["precondition"]["blue_withdrawn"])
                self.assertIsNone(result["precondition"]["kyverno_admission"])
                self.assertIsNone(result["precondition"]["traffic"])
                with self.assertRaises(FileExistsError):
                    m.deploy(tmp,head)
                self.assertEqual(len(m.actions), 1)

    def test_independent_configuration_pin(self):
        m = Memory().withdraw()
        _, head = m.replay()
        bad = dict(cfgSHA256="0"*64, checkpointSHA256=r.sha(head), permitSHA256=r.sha(m.ticket))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                m.deploy(tmp,head,bad)
            self.assertFalse(m.actions)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_prepare_only_between(self):
        m = Memory()
        state, head = m.replay()
        t = m.now*g.SECOND
        self.assertTrue(g.window(state,"between",t,t)["green_precondition"])
        with self.assertRaises(ValueError):
            g.window(state,"event-green",t,t)
        m.ticket["phase"] = "between"
        with tempfile.TemporaryDirectory() as tmp:
            m.deploy(tmp,head)
            self.assertEqual(m.actions,[("deployment",1)])

    def test_advisory_arm_is_not_trg(self):
        m = Memory()
        m.cfg["kyverno"]["arm"] = "K2"
        with self.assertRaises(ValueError):
            m.replay()

    def test_replay_duplicate_and_truncation(self):
        m = Memory().withdraw()
        state, head = m.replay()
        m.log.append(deepcopy(m.log[1]))
        self.assertEqual(m.replay(head), (state,head))
        m.log[-1]["audit"]["responseStatus"]["other"] = 1
        with self.assertRaises(ValueError):
            m.replay(head)
        other = Memory()
        with self.assertRaises(ValueError):
            other.replay(head)

    def test_wrong_decider(self):
        for mutation in (dict(username="system:serviceaccount:trg31-bg-system:advisory"),dict(uid=uid(999))):
            m = Memory()
            m.log[0]["audit"]["user"].update(mutation)
            with self.assertRaises(ValueError):
                m.replay()

    def test_audit_cannot_be_a_dry_run(self):
        m = Memory()
        m.log[0]["audit"]["requestURI"] += "?dryRun=All"
        with self.assertRaises(ValueError):
            m.replay()

    def test_no_second_controller(self):
        m = Memory()
        m.log[0]["audit"]["impersonatedUser"] = {"username":g.CONTROLLER}
        with self.assertRaises(ValueError):
            m.replay()

    def test_signature_tamper(self):
        m = Memory()
        m.view["rule"]["data"]["signature"] = base64.b64encode(b"x"*64).decode()
        with self.assertRaises(ValueError):
            m.replay()

    def test_pending_not_sufficient(self):
        m = Memory()
        m.push("blue", 1)
        m.push("green", 1, pending_only=True)
        state, _ = m.replay()
        with self.assertRaises(ValueError):
            g.window(state,"event-green",m.now*g.SECOND,m.now*g.SECOND)

    def test_terminal_and_fresh_green(self):
        m = Memory().withdraw()
        _, first = m.replay()
        m.push("blue", 2)
        m.push("green", 2)
        state, second = m.replay(first)
        self.assertEqual(state["blue"]["record"]["Isolation"],"full")
        m.push("green",4)
        later, _ = m.replay(second)
        t = (m.now + 12)*g.SECOND
        self.assertTrue(g.window(later,"event-green",t,t)["blue_withdrawn"])
        with self.assertRaises(ValueError):
            g.window(state,"event-green",t,t)

    def test_blue_cannot_reopen(self):
        m = Memory().withdraw()
        m.push("blue", 3)
        m.push("green", 3)
        with self.assertRaises(ValueError):
            m.replay()

    def test_cannot_extend_drain(self):
        m = Memory().withdraw()
        m.push("blue",2)
        m.push("green",2)
        for event in m.log[-4:-2]:
            ac = event["anchor"]["data"]
            ac["record"] = r.dump(dict(json.loads(ac["record"]),DrainUntil=stamp(m.now+11)))
            event["audit"]["responseObject"]["data"]["drainUntil"] = stamp(m.now+11)
        m.view["anchors"]["blue"] = deepcopy(m.log[-3]["anchor"])
        m.view["channels"]["blue"] = deepcopy(m.log[-3]["audit"]["responseObject"])
        with self.assertRaises(ValueError):
            m.replay()

    def test_generation_alias(self):
        m = Memory()
        m.log[1]["audit"]["responseObject"]["data"]["generation"] = "0"+str(m.now)
        with self.assertRaises(ValueError):
            m.replay()

    def test_old_generation_replay(self):
        m = Memory().withdraw()
        m.push("green",0)
        with self.assertRaises(ValueError):
            m.replay()

    def test_no_op_or_reverse_same_generation(self):
        m = Memory()
        m.push("green",0,True)
        with self.assertRaises(ValueError):
            m.replay()

    def test_margin_nanoseconds(self):
        m = Memory().withdraw()
        state, _ = m.replay()
        t = g.ns(state["green"]["record"]["Expires"])-g.MARGIN
        self.assertTrue(g.window(state,"event-green",t-100,t-1)["green_precondition"])
        with self.assertRaises(ValueError):
            g.window(state,"event-green",t-100,t)

    def test_policy_drift(self):
        m = Memory()
        m.view["policies"][0]["spec"]["failurePolicy"] = "Ignore"
        with self.assertRaises(ValueError):
            m.replay()

    def test_assessment_not_current(self):
        m = Memory()
        m.view["assessments"]["green"]["status"]["observedGeneration"] = 0
        with self.assertRaises(ValueError):
            m.replay()

    def test_wrong_receipt_block_and_uid(self):
        for changes in (dict(block="other"),dict(sourceUID=uid(991))):
            m = Memory()
            m.ticket.update(changes)
            with self.assertRaises(ValueError):
                g.permit_scope(m.lock,m.ticket,m.receipt,m.now)

    def test_changed_before_patch_consumes_nonce(self):
        m = Memory().withdraw()
        _, head = m.replay()
        m.drift = True
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                m.deploy(tmp,head)
            self.assertEqual(m.actions,[])
            m.drift = False
            with self.assertRaises(FileExistsError):
                m.deploy(tmp,head)


if __name__ == "__main__":
    unittest.main()
