#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only TRG / Kyverno handoff. No new writer of either decision channel."""
import calendar
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import render as r
import window as w

NS = "trg31-bg"
CONTROLLER = "system:serviceaccount:trg31-bg-system:controller"
BLUE = "14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb"
SIDES = ("blue", "green")
BACKENDS = {"K3": "R", "K4": "E"}
SECOND = 10**9
TTL = 12*SECOND
DRAIN = 14*SECOND
MARGIN = 5000000
AUTHORITY = "trg31-rule"
FIELDS = set(("assessmentUID workloadUID image backend generation state decidedAt expiresAt "
              "withdrawnAt drainUntil isolation operational").split())
RECORD = set(("Binding Generation Version Issued Decided Expires State Withdrawn DrainUntil Isolation Proof").split())
require = r.require


def ns(text):
    # RFC3339Nano in UTC. Never truncate the 5 ms safety margin to seconds.
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z", text)
    require(m, "bad UTC")
    parsed = dt.datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(parsed.timetuple())*SECOND + int((m[2] or "").ljust(9, "0"))


def uid(x):
    require(type(x) is str and re.fullmatch(r.UID, x) and x.strip("0-"), "bad uid")
    return x


def digest(x):
    require(type(x) is str and re.fullmatch(r.SHA, x) and x != "0"*64, "bad digest")
    return x


def check_lock(cfg, lock):
    r.validate(lock)
    k = cfg["kyverno"]
    require(cfg["schema"] == "trg.aks.green-link/1" and cfg["lockSHA256"] == r.sha(lock)
            and k["arm"] in BACKENDS and k["registry"] == lock["registry"] and k["run"] == lock["run"]
            and k["images"]["green"] == r.image(lock, "green")
            and k["images"]["blue"] == lock["registry"]+"/trg/ingress-nginx/controller@sha256:"+BLUE
            and k["binding"]["green"]["workloadUID"] == lock["targets"]["green"]["deploymentUID"]
            and type(cfg["drainAllowed"]) is bool, "scope drift")
    ids = [cfg["ruleUID"], cfg["controllerUID"], *cfg["policyUIDs"].values()]
    for side in SIDES:
        link, anchor = k["binding"][side], cfg["anchors"][side]
        require(type(link["minGen"]) is int and link["minGen"] >= 1, "invalid floor")
        ids.extend([link["uid"], link["workloadUID"], link["assessmentUID"], anchor["uid"], anchor["serviceUID"]])
        digest(anchor["specHash"])
    require(len({uid(x) for x in ids}) == len(ids), "shared identities")
    digest(cfg["attestationSHA256"])
    return k


def check_proofs(cfg, records, current):
    proofs = {r.sha(x): x for x in [rec["Proof"] for rec in records] + [current]}
    for proof in proofs.values():
        require(set(proof) == {"Payload", "Signature"}, "envelope")
    request = dict(kyverno=cfg["kyverno"], signer=cfg["signer"], proofs=list(proofs.values()))
    wire = r.dump(request).encode()
    require(len(wire) <= 8 << 20, "oversize history")
    proc = subprocess.run(["node", str(HERE/"verify.cjs")], input=wire, timeout=12, capture_output=True,
                          env={"PATH": os.environ["PATH"]})
    require(proc.returncode == 0, "policy or advisory unverified")
    result = json.loads(proc.stdout, object_pairs_hook=r.unique)
    require(len(result["rules"]) == len(proofs), "missing rule")
    for rule in result["rules"]:
        k, scope = cfg["kyverno"], rule["scope"]
        require(rule["schema"] == "trg31-bg-advisory/v1" and rule["advisory"] == "CVE-2025-1974"
                and rule["component"] == "ingress-nginx/controller" and rule["affected"] == "v1.12.0"
                and rule["fixed"] == "v1.12.1" and scope["run"] == k["run"] and scope["namespace"] == NS
                and scope["drainAllowed"] is cfg["drainAllowed"]
                and scope["attestationSHA256"] == cfg["attestationSHA256"]
                and rule["mode"] in ("prepare", "drain", "full")
                and (rule["mode"] != "drain" or scope["drainAllowed"])
                and ns(rule["issuedAt"])//1000 == rule["generation"]
                and ns(rule["expiresAt"])-ns(rule["issuedAt"]) == TTL, "signed scope")
        for side in SIDES:
            b = k["binding"][side]
            require(scope[side] == dict(image=k["images"][side], deploymentUID=b["workloadUID"],
                    assessmentUID=b["assessmentUID"], serviceUID=cfg["anchors"][side]["serviceUID"]),
                    "signed identity")
    return dict(zip(proofs, result["rules"])), result["policies"]


def cm(row, name, identity):
    require(row["apiVersion"] == "v1" and row["kind"] == "ConfigMap" and not row.get("binaryData"),
            "wrong channel type")
    md = w.metadata(row, name, NS, identity)
    require(type(md["resourceVersion"]) is str, "opaque resource version")
    return md


def labels(side, link):
    return {"trg31.io/target": side, "trg31.io/manager": "controller31",
            "trg31.io/assessment": link["assessmentUID"], "trg31.io/workload": link["workloadUID"]}


def anchor_record(cfg, side, row):
    ref = cfg["anchors"][side]
    b = cfg["kyverno"]["binding"][side]
    md = cm(row, "trg31-anchor-"+side, ref["uid"])
    require(md["labels"] == labels(side, b) and set(row["data"]) == {"record"}, "anchor drift")
    rec = json.loads(row["data"]["record"], object_pairs_hook=r.unique)
    k = cfg["kyverno"]
    expected = dict(Backend=BACKENDS[k["arm"]], AssessmentUID=b["assessmentUID"],
                    WorkloadUID=b["workloadUID"], Image=k["images"][side], SpecHash=ref["specHash"],
                    ServiceUID=ref["serviceUID"], Run=k["run"], RuleUID=cfg["ruleUID"], Side=side)
    require(set(rec) == RECORD and rec["Binding"] == expected, "anchor scope mismatch")
    return rec


def projection(rec, op):
    b = rec["Binding"]
    return dict(assessmentUID=b["AssessmentUID"], workloadUID=b["WorkloadUID"], image=b["Image"],
                backend=b["Backend"], generation=str(rec["Generation"]), state=rec["State"],
                decidedAt=rec["Decided"], expiresAt=rec["Expires"], withdrawnAt=rec["Withdrawn"],
                drainUntil=rec["DrainUntil"], isolation=rec["Isolation"], operational=op)


def verify_record(cfg, side, rec, rule):
    gen, state, isolation = rec["Generation"], rec["State"], rec["Isolation"]
    issued, decided, expires = [ns(rec[k]) for k in ("Issued", "Decided", "Expires")]
    require(type(gen) is int and type(rec["Version"]) is int
            and gen == rec["Version"] == rule["generation"] and rec["Issued"] == rule["issuedAt"]
            and gen >= cfg["kyverno"]["binding"][side]["minGen"]
            and issued <= decided < expires and expires-decided <= TTL, "stale or invalid generation")
    if side == "blue" and rule["mode"] != "prepare":
        start, end = ns(rec["Withdrawn"]), ns(rec["DrainUntil"])
        require(state == "REVOKED" and isolation in ("drain", "full") and start <= decided
                and 0 <= end-start <= DRAIN and expires-decided == TTL, "bad withdrawal")
        if isolation == "drain":
            require(rule["mode"] == "drain" and start == decided and end-start == DRAIN
                    and ns(rule["expiresAt"]) > decided, "invalid drain")
    else:
        require(state == "TRUSTED" and isolation == "open" and not rec["Withdrawn"] and not rec["DrainUntil"]
                and rec["Expires"] == rule["expiresAt"], "trust projection drift")


def acknowledged(cfg, line, rec):
    side = line["side"]
    b = cfg["kyverno"]["binding"][side]
    event = line["audit"]
    require(event["stage"] == "ResponseComplete" and event["level"] == "RequestResponse"
            and event["verb"] in ("create", "update") and not event.get("impersonatedUser")
            and event["user"]["username"] == CONTROLLER and event["user"]["uid"] == cfg["controllerUID"]
            and event["responseStatus"]["code"] == (201 if event["verb"] == "create" else 200),
            "unproven author")
    ref, row = event["objectRef"], event["responseObject"]
    name = "trg31-decision-"+side
    require(ref["resource"] == "configmaps" and ref["namespace"] == NS and ref["name"] == name
            and not ref.get("apiGroup") and not ref.get("subresource"), "wrong audit resource")
    path = "/api/v1/namespaces/"+NS+"/configmaps"+("/"+name if event["verb"] == "update" else "")
    require(event["requestURI"] == path, "unverified or dry-run mutation")
    md = cm(row, name, b["uid"])
    data = row["data"]
    require(md["labels"] == labels(side, b) and set(data) == FIELDS and data["operational"] in ("pending","applied")
            and data == projection(rec, data["operational"]), "channel and anchor disagree")
    lo, hi = ns(event["requestReceivedTimestamp"]), ns(event["stageTimestamp"])
    require(lo <= hi and ns(rec["Decided"]) <= hi + 5000000, "audit timing mismatch")
    return dict(record=rec, data=data, rv=md["resourceVersion"],
                anchor_rv=line["anchor"]["metadata"]["resourceVersion"], audit_id=uid(event["auditID"]),
                api_interval_ns=[lo, hi])


def transition(previous, item, verb):
    rec = item["record"]
    pending = item["data"]["operational"] == "pending"
    if previous is None:
        require(verb == "create" and pending and rec["Isolation"] != "drain", "missing genesis")
        if rec["State"] == "REVOKED":
            require(rec["Withdrawn"] == rec["DrainUntil"] == rec["Decided"], "invalid initial withdrawal")
        return
    old = previous["record"]
    require(item["api_interval_ns"][1] >= previous["api_interval_ns"][0], "audit order")
    require(verb == "update" and rec["Generation"] >= old["Generation"]
            and ns(rec["Decided"]) >= ns(old["Decided"]), "replacement or regression")
    if rec["Generation"] == old["Generation"]:
        require(rec == old and previous["anchor_rv"] == item["anchor_rv"]
                and previous["data"]["operational"] == "pending" and not pending,
                "same-generation mutation")
        return
    require(pending and previous["anchor_rv"] != item["anchor_rv"], "missing pending write")
    if old["State"] == "REVOKED":
        require(rec["State"] == "REVOKED" and old["Isolation"] == "drain" and rec["Isolation"] == "full"
                and rec["Withdrawn"] == old["Withdrawn"] and rec["DrainUntil"] == old["DrainUntil"],
                "revocation is terminal")
    elif rec["Isolation"] == "full":
        require(rec["Withdrawn"] == rec["DrainUntil"] == rec["Decided"], "invalid full withdrawal")
    elif rec["Isolation"] == "drain":
        require(previous["data"]["operational"] == "applied" and ns(old["Expires"]) > ns(rec["Decided"]),
                "unconfirmed predecessor")


def history(cfg, rows, records, rules, checkpoint):
    """Replay the complete API history, checking the externally retained prefix."""
    head = r.sha({"config": cfg})
    seen, versions, state = {}, set(), {}
    count = 0
    ancestor = checkpoint == {"count": 0, "head": head}
    for line, rec in zip(rows, records):
        side = line["side"]
        rule = rules[r.sha(rec["Proof"])]
        verify_record(cfg, side, rec, rule)
        item = acknowledged(cfg, line, rec)
        token = item["audit_id"]
        stamp = r.sha(line)
        if token in seen:
            require(seen[token] == stamp, "conflicting audit delivery")
            continue
        require((side, item["rv"]) not in versions, "reused revision")
        transition(state.get(side), item, line["audit"]["verb"])
        versions.add((side, item["rv"]))
        seen[token] = stamp
        state[side] = item
        count += 1
        head = r.sha(dict(parent=head, event=stamp))
        if checkpoint == {"count": count, "head": head}:
            ancestor = True
    require(ancestor and set(state) == set(SIDES), "missing history or checkpoint rollback")
    return state, dict(count=count, head=head)

def observed_policies(cfg, expected, policies):
    indexed = {obj["metadata"]["name"]:obj for obj in policies}
    require(len(indexed) == len(policies) == len(expected)
            and set(indexed) == set(cfg["policyUIDs"]), "policy inventory mismatch")
    for item in expected:
        name = item["metadata"]["name"]
        installed = indexed[name]
        md = w.metadata(installed, name, None, cfg["policyUIDs"][name])
        require(installed["apiVersion"] == item["apiVersion"] and installed["kind"] == item["kind"]
                and r.dump(installed["spec"]) == r.dump(item["spec"]), "Kyverno policy drift")
        ready = [c for c in installed["status"]["conditions"] if c["type"] == "Ready"]
        require(len(ready) == 1 and ready[0]["status"] == "True"
                and ready[0].get("observedGeneration", installed["status"].get("observedGeneration"))
                == md["generation"], "Kyverno readiness missing")


def assess(cfg, side, row, last):
    b = cfg["kyverno"]["binding"][side]
    md = w.metadata(row, side, NS, b["assessmentUID"])
    rec = last["record"]
    status = row["status"]
    require(row["spec"]["artifactRef"] == bimage(cfg, side)
            and row["spec"]["workload"] == dict(kind="Deployment", name=side, namespace=NS)
            and status["observedGeneration"] == md["generation"] and status["trustState"] == rec["State"],
            "assessment mismatch")
    applied = [c for c in status["conditions"] if c["type"] == "TRG31Applied"]
    require(len(applied) == 1 and applied[0]["status"] == "True"
            and applied[0]["observedGeneration"] == md["generation"]
            and applied[0]["message"] == "generation=%d operational=applied" % rec["Generation"],
            "unacknowledged projection")


def bimage(cfg, side):
    return cfg["kyverno"]["images"][side]


def replay(lock, cfg, rows, observed, checkpoint):
    """Build the verified high-water mark. No activation or API access."""
    k = check_lock(cfg, lock)
    require(0 < len(rows) <= 1024 and type(checkpoint["count"]) is int and checkpoint["count"] >= 0,
            "unbounded log or invalid prefix")
    digest(checkpoint["head"])
    records = [anchor_record(cfg, row["side"], row["anchor"]) for row in rows]
    source = observed["rule"]
    cm(source, AUTHORITY, cfg["ruleUID"])
    require(set(source["data"]) == {"payload", "signature"}, "advisory shape")
    current = dict(Payload=source["data"]["payload"], Signature=source["data"]["signature"])
    rules, policies = check_proofs(cfg, records, current)
    state, head = history(cfg, rows, records, rules, checkpoint)
    observed_policies(cfg, policies, observed["policies"])
    active = rules[r.sha(current)]
    for side in SIDES:
        latest = state[side]
        anchor = observed["anchors"][side]
        output = observed["channels"][side]
        ref = k["binding"][side]
        md = cm(output, "trg31-decision-"+side, ref["uid"])
        require(md["labels"] == labels(side, ref) and md["resourceVersion"] == latest["rv"]
                and output["data"] == latest["data"]
                and anchor_record(cfg, side, anchor) == latest["record"]
                and anchor["metadata"]["resourceVersion"] == latest["anchor_rv"], "unmatched API view")
        rec = latest["record"]
        if rec["State"] == "TRUSTED":
            require(rec["Proof"] == current, "new source not yet projected")
        else:
            require(active["generation"] >= rec["Generation"] and active["mode"] != "prepare"
                    and (active["generation"] != rec["Generation"] or rec["Proof"] == current)
                    and (active["mode"] != "full" or rec["Isolation"] == "full"), "withdrawal drift")
        if latest["data"]["operational"] == "applied":
            assess(cfg, side, observed["assessments"][side], latest)
    return state, head


def permit_scope(lock, ticket, receipt, now):
    w.permit(lock, ticket, now, "deploy")
    require(ticket["channel"] == "green" and ticket["receiptSHA256"] == r.sha(receipt)
            and ticket["nonce"] != receipt["nonce"] and all(ticket[k] == receipt[k] for k in
                ("channel","block","version","lockSHA256","sourceUID","syncUID","policyUID","bindingUID")),
            "wrong Flux receipt")


def window(state, phase, lo_ns, hi_ns):
    """Conservative interval around the final check. No rounding to milliseconds."""
    require(type(lo_ns) is int and type(hi_ns) is int and 0 < lo_ns <= hi_ns, "time interval")
    for side in SIDES:
        item = state[side]
        rec = item["record"]
        require(item["data"]["operational"] == "applied" and ns(rec["Decided"]) <= lo_ns
                and item["api_interval_ns"][1] <= lo_ns, "pending or future decision")
        if rec["State"] == "TRUSTED":
            require(ns(rec["Expires"]) > hi_ns + MARGIN, "expired or insufficient lease")
    require(state["green"]["record"]["State"] == "TRUSTED", "green refused")
    withdrawn = state["blue"]["record"]["State"] == "REVOKED"
    require(phase == "between" or (phase == "event-green" and withdrawn), "withdrawal not confirmed")
    return dict(green_precondition=True, blue_withdrawn=withdrawn, checked_ns=[lo_ns, hi_ns],
                decision_generation={k:state[k]["record"]["Generation"] for k in SIDES},
                channel_api_ns={k:state[k]["api_interval_ns"] for k in SIDES},
                kyverno_admission=None, trg_admission=None, confinement=None, traffic=None)


def live(api):
    """Only GETs, on the same client as the prepared deployment."""
    snapshot = dict(policies=[], channels={}, anchors={}, assessments={})
    for side in SIDES:
        for field, kind, name in (
            ("assessments", "artifacttrustassessments.trust.trustgap.io", side),
            ("anchors", "configmap", "trg31-anchor-"+side),
            ("channels", "configmap", "trg31-decision-"+side),
        ):
            snapshot[field][side] = api.get(kind, name, NS)
    snapshot["rule"] = api.get("configmap", AUTHORITY, NS)
    return snapshot


class CheckedClient:
    """Delegate read calls. Permit exactly one Green 0 -> 1 through window.Workflow."""
    def __init__(self, base, lock, ticket, receipt, cfg, rows, snapshot, checkpoint, clock):
        self.base, self.lock, self.ticket, self.receipt = base, lock, ticket, receipt
        self.cfg, self.rows, self.snapshot, self.checkpoint = cfg, rows, snapshot, checkpoint
        self.clock, self.used, self.evidence = clock, False, None

    def get(self, *args):
        return self.base.get(*args)

    def verify(self):
        return self.base.verify()

    def patch(self, kind, row, ops):
        require(not self.used and kind == "deployment", "unexpected operation")
        self.used = True
        target = self.lock["targets"]["green"]
        w.metadata(row, "green", NS, target["deploymentUID"])
        require(r.sha(row["spec"]) == target["specSHA256"] and ops == [
            dict(op="test", path="/spec/template/spec/containers/0/image", value=r.image(self.lock, "green")),
            dict(op="test", path="/spec/replicas", value=0),
            dict(op="replace", path="/spec/replicas", value=1)], "patch outside reviewed scope")
        self.base.verify()
        current = live(self.base)
        for obj in self.snapshot["policies"]:
            require(obj["kind"] in ("GeneratingPolicy", "ValidatingPolicy", "ImageValidatingPolicy"),
                    "unrecognized policy kind")
            resource = obj["kind"].lower()[:-1]+"ies.policies.kyverno.io"
            current["policies"].append(self.base.get(resource, obj["metadata"]["name"], None))
        require(r.sha(current) == r.sha(self.snapshot), "changed after observation")
        state, head = replay(self.lock, self.cfg, self.rows, current, self.checkpoint)
        require(head == self.checkpoint, "checkpoint not externally committed")
        lo, hi = self.clock()
        for bound in (lo, hi):
            permit_scope(self.lock, self.ticket, self.receipt, bound//SECOND)
        self.evidence = dict(window(state, self.ticket["phase"], lo, hi), checkpoint=head)
        return self.base.patch(kind, row, ops)


def deploy(api, lock, ticket, receipt, cfg, rows, snapshot, checkpoint, clock, private_dir, approved):
    """Only for the authorized orchestrator. External durable state and exclusive ownership required."""
    require(approved == dict(cfgSHA256=r.sha(cfg), checkpointSHA256=r.sha(checkpoint),
                            permitSHA256=r.sha(ticket)), "external authorization mismatch")
    permit_scope(lock, ticket, receipt, time.time())
    state, head = replay(lock, cfg, rows, snapshot, checkpoint)
    require(head == checkpoint, "first persist and pin the new checkpoint")
    window(state, ticket["phase"], *clock())
    # Use the same namespace of single-use nonces as window.py. Persist before any side effect.
    path = Path(private_dir)
    require(path.is_dir() and not path.is_symlink(), "private nonce directory required")
    with (path/(ticket["nonce"]+".started")).open("xb") as f:
        f.write((r.dump(dict(permitSHA256=r.sha(ticket), checkpoint=head))+"\n").encode())
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    proxy = CheckedClient(api, lock, ticket, receipt, cfg, rows, snapshot, checkpoint, clock)
    result = w.Workflow(proxy, lock, ticket).deploy(receipt)
    report = dict(gitops=result, precondition=proxy.evidence)
    r.write(path/(ticket["nonce"]+".json"), report)
    return report


def main():
    # Offline only. A successful replay never calls deploy() or invokes kubectl.
    bundle = json.load(sys.stdin, object_pairs_hook=r.unique)
    require(len(sys.argv) == 3 and digest(sys.argv[1]) == r.sha(bundle["cfg"])
            and digest(sys.argv[2]) == r.sha(bundle["checkpoint"]), "untrusted configuration")
    state, checkpoint = replay(bundle["lock"], bundle["cfg"], bundle["rows"], bundle["observed"], bundle["checkpoint"])
    print(r.dump(dict(checkpoint=checkpoint, checkpointSHA256=r.sha(checkpoint),
                      operational={k:state[k]["data"]["operational"] for k in SIDES},
                      generation={k:state[k]["record"]["Generation"] for k in SIDES},
                      deployed=False)))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Unverified authority, history or snapshot")
