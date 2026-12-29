#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bounded synchronization and deployment from a pinned, suspended source."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render as r

GIT = "gitrepositories." + r.SRC
KS = "kustomizations." + r.KUS
POLICY = "validatingadmissionpolicies.admissionregistration.k8s.io"
BINDING = "validatingadmissionpolicybindings.admissionregistration.k8s.io"


def metadata(row, name, ns, uid):
    md = row["metadata"]
    r.require(md.get("name") == name and md.get("namespace") == ns and md.get("uid") == uid
              and md.get("resourceVersion") and not md.get("deletionTimestamp")
              and not md.get("ownerReferences"), "unknown or terminating object")
    return md


def permit(lock, p, now, action):
    keys = {"version", "channel", "phase", "block", "action", "lockSHA256", "nonce", "issued", "until",
            "sourceUID", "syncUID", "policyUID", "bindingUID", "receiptSHA256"}
    r.require(set(p) == keys and type(p["version"]) is int and p["version"] == 1, "authorization schema")
    c = p["channel"]
    r.require(c in lock["targets"] and action in ("sync", "deploy") and p["action"] == action
              and r.sha(lock) == p["lockSHA256"] and re.fullmatch(r.TOKEN, p["block"]), "authorization scope")
    r.require(p["phase"] == "between" or (p["phase"] == "event-green" and c == "green"
              and action == "deploy"), "window closed")
    r.require(type(p["issued"]) is int and type(p["until"]) is int and p["issued"] <= now < p["until"]
              and 0 < p["until"] - p["issued"] <= 240, "invalid authorization time")
    r.require(re.fullmatch(r.UID, p["nonce"]), "request nonce")
    uids = [p[k] for k in ("sourceUID", "syncUID", "policyUID", "bindingUID")]
    r.require(all(re.fullmatch(r.UID, x) for x in uids) and len(set(uids)) == len(uids), "authorization UID")
    r.require((action == "sync" and p["receiptSHA256"] is None) or
              (action == "deploy" and re.fullmatch(r.SHA, p["receiptSHA256"])), "receipt requirement")
    return p


def check_spec(kind, row, desired, uid, suspended):
    md = metadata(row, desired["metadata"]["name"], r.OPS, uid)
    r.require(md["labels"][r.LABEL] == desired["metadata"]["labels"][r.LABEL], "Flux ownership")
    spec = dict(row["spec"])
    # Absence of the omitempty fields below means false.
    for field in (["force", "wait"] if kind == KS else []):
        spec.setdefault(field, False)
    spec.setdefault("suspend", False)
    if kind == GIT and spec.get("provider") == "generic":
        del spec["provider"]
    if kind == KS and spec.get("sourceRef", {}).get("apiVersion") == r.SRC + "/v1":
        spec["sourceRef"] = dict(spec["sourceRef"])
        del spec["sourceRef"]["apiVersion"]
    # Kubernetes metav1.Duration may serialize 24h as 24h0m0s and 60s as 1m0s.
    if spec.get("interval") == "24h0m0s":
        spec["interval"] = "24h"
    if kind == GIT and spec.get("timeout") in ("1m", "1m0s"):
        spec["timeout"] = "60s"
    r.require(r.dump(spec) == r.dump(dict(desired["spec"], suspend=suspended)), "Flux spec drift")
    return md


def ready(row, request):
    md, status = row["metadata"], row.get("status", {})
    conditions = status.get("conditions", [])
    active = [x for x in conditions if x["type"] == "Ready"]
    return (len(active) == 1 and active[0]["status"] == "True"
            and active[0]["observedGeneration"] == md["generation"]
            and status.get("observedGeneration") == md["generation"]
            and status.get("lastHandledReconcileAt") == request
            and md["annotations"].get(r.REQUEST) == request
            and not any(x["type"] in ("Reconciling", "Stalled") and x["status"] == "True" for x in conditions))


def revision(row, lock):
    artifact = row["status"]["artifact"]
    rev = artifact["revision"]
    r.require(rev in {"sha1:" + lock["revision"], r.BRANCH + "@sha1:" + lock["revision"]}
              and re.fullmatch("sha256:" + r.SHA, artifact["digest"]), "unexpected Git revision")
    return rev, artifact["digest"]


class Client:
    def __init__(self, lock):
        self.lock = lock
        self.ctx = lock["context"]

    def call(self, cmd, timeout=12):
        # No shell interpolation and no credential or object dump on errors.
        p = subprocess.run(["kubectl", "--context", self.ctx, "--request-timeout=8s"] + cmd,
                           capture_output=True, timeout=timeout, check=False)
        r.require(p.returncode == 0, "API operation failed")
        return p.stdout

    def get(self, kind, name, ns):
        args = ["get", kind, name, "-o", "json"]
        if ns:
            args += ["--namespace", ns]
        return json.loads(self.call(args), object_pairs_hook=r.unique)

    def verify(self):
        url = self.call(["config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"]).decode()
        r.require(url == self.lock["server"], "unknown API server")
        insecure = self.call(["config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.insecure-skip-tls-verify}"])
        r.require(insecure in (b"", b"false"), "TLS verification required")
        for ns, uid in self.lock["namespaces"].items():
            metadata(self.get("namespace", ns, None), ns, None, uid)

    def patch(self, kind, row, ops):
        md = row["metadata"]
        tests = [dict(op="test", path="/metadata/"+k, value=md[k]) for k in ("uid", "resourceVersion")]
        args = ["patch", kind, md["name"], "--namespace", md["namespace"], "--type=json",
                "-p", r.dump(tests + ops), "-o", "json"]
        return json.loads(self.call(args), object_pairs_hook=r.unique)


class Workflow:
    def __init__(self, api, lock, p):
        self.api = api
        self.lock = lock
        self.p = p
        self.c = p["channel"]
        self.target = lock["targets"][self.c]
        self.name = r.identity(self.c)
        self.desired = dict(zip((GIT, KS), r.declarations(lock, self.c)))
        self.uids = {GIT: p["sourceUID"], KS: p["syncUID"]}

    def authorization(self, action):
        permit(self.lock, self.p, time.time(), action)

    def policy(self):
        for kind, uid, expected in zip((POLICY, BINDING), ("policyUID", "bindingUID"), r.guard(self.lock, self.c)):
            row = self.api.get(kind, self.name, None)
            metadata(row, self.name, None, self.p[uid])
            spec = dict(row["spec"])
            if kind == POLICY:
                match = dict(spec["matchConstraints"])
                for key, default in (("namespaceSelector", {}), ("objectSelector", {}), ("matchPolicy", "Equivalent")):
                    if match.get(key) == default:
                        del match[key]
                spec["matchConstraints"] = match
                status = row.get("status", {})
                r.require(status.get("observedGeneration") == row["metadata"]["generation"]
                          and not status.get("typeChecking", {}).get("expressionWarnings"), "unqualified policy")
            r.require(r.dump(spec) == r.dump(expected["spec"]), "approval guard drift")

    def get_flux(self, kind, suspended):
        row = self.api.get(kind, self.name, r.OPS)
        check_spec(kind, row, self.desired[kind], self.uids[kind], suspended)
        return row

    def pin(self, require_content=True):
        name = r.pin(self.c)
        row = self.api.get("configmap", name, r.SYSTEM)
        md = metadata(row, name, r.SYSTEM, self.target["configUID"])
        labels = md["labels"]
        r.require(labels[r.LABEL] == self.c and not row.get("binaryData"), "pin drift")
        if require_content or row.get("data"):
            r.require(row.get("data") == r.intent(self.lock, self.c) and
                      labels[r.KUS+"/name"] == self.name and labels[r.KUS+"/namespace"] == r.OPS, "pin mismatch")
        return md["resourceVersion"]

    def enable(self, kind):
        self.api.verify()
        self.policy()
        row = self.get_flux(kind, True)
        annotation = row["metadata"]["annotations"]
        n = self.p["nonce"]
        r.require(annotation.get(r.REQUEST) != n and row.get("status", {}).get("lastHandledReconcileAt") != n,
                  "request already handled")
        self.authorization("sync")
        self.api.patch(kind, row, [
            dict(op="test", path="/spec/suspend", value=True),
            dict(op="add", path="/metadata/annotations/reconcile.fluxcd.io~1requestedAt", value=n),
            dict(op="replace", path="/spec/suspend", value=False)])
        deadline = time.monotonic() + 80
        while time.monotonic() < deadline:
            self.authorization("sync")
            current = self.get_flux(kind, False)
            if ready(current, n):
                return current
            time.sleep(2)
        raise ValueError("synchronization deadline")

    def suspend(self, kind):
        # Re-closing the channel is independent of the authorization timeout.
        self.api.verify()
        row = self.api.get(kind, self.name, r.OPS)
        if row["spec"].get("suspend") is not True:
            md = check_spec(kind, row, self.desired[kind], self.uids[kind], False)
            r.require(md["annotations"].get(r.REQUEST) == self.p["nonce"], "other operation active")
            self.api.patch(kind, row, [dict(op="add", path="/spec/suspend", value=True)])
        self.get_flux(kind, True)

    def sync(self):
        self.authorization("sync")
        self.api.verify()
        self.policy()
        self.pin(False)
        for kind in (GIT, KS):
            self.get_flux(kind, True)
        self.prepared()
        try:
            git = self.enable(GIT)
            revision(git, self.lock)
            ks = self.enable(KS)
            self.pin()
        finally:
            try:
                self.suspend(KS)
            finally:
                self.suspend(GIT)
        self.authorization("sync")
        expect = self.state(self.p["nonce"])
        r.require(expect["observed"] == [git["metadata"]["generation"], ks["metadata"]["generation"]],
                  "generation advanced during synchronization")
        time.sleep(2)
        self.check(expect)
        self.authorization("sync")
        return expect

    def state(self, nonce):
        self.api.verify()
        self.policy()
        git, ks = (self.get_flux(kind, True) for kind in (GIT, KS))
        rev, digest = revision(git, self.lock)
        versions, observed = {}, []
        for kind, row in ((GIT, git), (KS, ks)):
            md, status = row["metadata"], row["status"]
            versions[kind] = md["resourceVersion"]
            r.require(md["annotations"][r.REQUEST] == nonce and status.get("lastHandledReconcileAt") == nonce,
                      "request drift")
            r.require(not any(x["type"] in ("Reconciling", "Stalled") and x["status"] == "True"
                              for x in status.get("conditions", [])), "Flux not quiescent")
            r.require(any(x["type"] == "Ready" and x["status"] == "True"
                          and x["observedGeneration"] == md["generation"]-1
                          for x in status.get("conditions", [])), "missing active generation proof")
            observed.append(md["generation"]-1)
        r.require(ks["status"]["lastAppliedRevision"] == ks["status"]["lastAttemptedRevision"] == rev,
                  "revision mismatch")
        inventory = ks["status"]["inventory"]["entries"]
        expected = r.SYSTEM + "_" + r.pin(self.c) + "__ConfigMap"
        r.require(len(inventory) == 1 and inventory[0]["id"] == expected and inventory[0]["v"] == "v1",
                  "unexpected inventory")
        versions["pin"] = self.pin()
        return dict(version=1, channel=self.c, nonce=nonce, block=self.p["block"], lockSHA256=r.sha(self.lock),
                    observed=observed, versions=versions, revision=rev, artifact=digest,
                    sourceUID=self.p["sourceUID"], syncUID=self.p["syncUID"],
                    policyUID=self.p["policyUID"], bindingUID=self.p["bindingUID"])

    def check(self, receipt):
        r.require(r.dump(receipt) == r.dump(self.state(receipt["nonce"])), "suspension receipt mismatch")

    def prepared(self):
        ns, name, sa, container, _ = r.TARGETS[self.c]
        row = self.api.get("deployment", name, ns)
        md = metadata(row, name, ns, self.target["deploymentUID"])
        spec, status = row["spec"], row.get("status", {})
        pod = spec["template"]["spec"]
        r.require(r.sha(spec) == self.target["specSHA256"] and spec["replicas"] == 0
                  and md["labels"][r.LABEL] == self.c and not spec.get("paused")
                  and md["generation"] == status["observedGeneration"]
                  and not any(status.get(k) for k in ("replicas", "availableReplicas", "terminatingReplicas"))
                  and pod["serviceAccountName"] == sa and len(pod["containers"]) == 1
                  and pod["containers"][0]["name"] == container, "unknown or active workload")
        current = pod["containers"][0]
        r.require(current["image"] == r.image(self.lock, self.c), "prepared image must match Git pin")
        if self.c == "controller":
            r.require(spec["strategy"]["type"] == "Recreate" and current.get("command", ["/trg-controller"]) == ["/trg-controller"],
                      "unapproved controller rollout")
            r.require([e.get("value") for e in current["env"] if e["name"] == "TRG31_PLAN"] == ["/etc/trg/plan.json"],
                      "unexpected plan path")
            volumes = [v for v in pod["volumes"] if v["name"] == "plan"]
            mounts = [v for v in current["volumeMounts"] if v["name"] == "plan"]
            r.require(len(volumes) == len(mounts) == 1 and mounts[0]["mountPath"] == "/etc/trg"
                      and mounts[0]["readOnly"] and not mounts[0].get("subPath") and
                      volumes[0]["configMap"]["name"] == "trg-multitrust-plan" and
                      not volumes[0]["configMap"].get("items"), "wrong inventory mount")
            plan = self.api.get("configmap", "trg-multitrust-plan", ns)
            metadata(plan, "trg-multitrust-plan", ns, self.target["planUID"])
            r.require(plan["immutable"] is True and set(plan["data"]) == {"plan.json"}
                      and r.hashlib.sha256(plan["data"]["plan.json"].encode()).hexdigest() == self.target["planSHA256"],
                      "inventory drift")
        return row

    def deploy(self, receipt):
        self.authorization("deploy")
        r.require(self.p["receiptSHA256"] == r.sha(receipt) and self.p["nonce"] != receipt["nonce"], "wrong receipt")
        self.check(receipt)
        row = self.prepared()
        ns, name, _, _, _ = r.TARGETS[self.c]
        want = r.image(self.lock, self.c)
        # One resourceVersion-guarded action. No image override, no traffic switch.
        self.authorization("deploy")
        new = self.api.patch("deployment", row, [
            dict(op="test", path="/spec/template/spec/containers/0/image", value=want),
            dict(op="test", path="/spec/replicas", value=0),
            dict(op="replace", path="/spec/replicas", value=1)])
        desired = dict(row["spec"], replicas=1)
        generation = row["metadata"]["generation"] + 1
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            md = metadata(new, name, ns, self.target["deploymentUID"])
            r.require(md["generation"] == generation and r.dump(desired) == r.dump(new["spec"]), "unexpected rollout")
            status = new.get("status", {})
            if (status.get("observedGeneration") == generation
                    and all(status.get(key) == 1 for key in ("replicas", "readyReplicas", "availableReplicas", "updatedReplicas"))):
                self.check(receipt)
                return dict(channel=self.c, block=self.p["block"], generation=generation,
                            resourceVersion=md["resourceVersion"], digest=self.target["digest"], receiptSHA256=r.sha(receipt))
            time.sleep(2)
            new = self.api.get("deployment", name, ns)
        raise ValueError("rollout deadline reached")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "sync", "deploy"])
    parser.add_argument("--lock", required=True)
    parser.add_argument("--receipt")
    parser.add_argument("--permit")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    lock = r.validate(r.read(args.lock))
    api = Client(lock)
    if args.action == "check":
        r.require(args.receipt and not args.out and not args.permit, "check uses a receipt")
        receipt = r.read(args.receipt)
        Workflow(api, lock, receipt).check(receipt)
        print("verified " + r.sha(receipt))
        return
    r.require(args.permit and args.out and (bool(args.receipt) == (args.action == "deploy")), "missing inputs")
    p = permit(lock, r.read(args.permit), time.time(), args.action)
    # The orchestrator owns the directory, exclusivity and event clock. A
    # consumed nonce is not retried automatically, even if the request times out.
    args.out.mkdir(mode=0o700, exist_ok=True)
    r.write(args.out/(p["nonce"]+".started"), {"permitSHA256": r.sha(p)})
    flow = Workflow(api, lock, p)
    result = flow.sync() if args.action == "sync" else flow.deploy(r.read(args.receipt))
    r.write(args.out/(p["nonce"]+".json"), result)
    print("verified " + r.sha(result))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        sys.exit("unverified operation, stop and inspect before proceeding")
