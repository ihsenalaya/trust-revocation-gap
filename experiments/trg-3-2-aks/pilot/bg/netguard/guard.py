"""Render the existing benign controls plus namespaced Cilium denies. Offline only."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import os

base = Path(os.environ["BG31"]).resolve(strict=True)
asserted = hashlib.sha256((base/"warm.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest()
if asserted != "9372471975fcf6dce0f2dcad21fce339233aa562e63aa8faec75bc025573aa24":
    raise ValueError("unexpected warm.py")
sys.path.insert(0, str(base))
import warm  # checks the four upstream source hashes before import
from warm import p, audit

ENTITIES = ["host", "remote-node", "world"]
METADATA = "169.254.169.254/32"


def denies(a):
    for ns in (p.LAB, p.SYS):
        yield dict(apiVersion="cilium.io/v2", kind="CiliumNetworkPolicy",
            metadata={"name":"bg-probe-deny", "namespace":ns, "labels":{p.RUN:a.run}},
            spec=dict(endpointSelector={"matchLabels":{p.RUN:a.run},
                    "matchExpressions":[{"key":p.MARK, "operator":"Exists"}]},
                egressDeny=[{"toCIDR":[METADATA]}, {"toEntities":ENTITIES}],
                ingressDeny=[{"fromEntities":ENTITIES}]))


def manifest(a, stage, servers=None):
    p.scope(a)
    if stage == "namespaces":
        objs = [q for q in p.fence(a) if q["kind"] == "Namespace"]
    elif stage == "fence":
        objs = [q for q in p.fence(a) if q["kind"] != "Namespace"] + list(denies(a))
    elif stage == "probe":
        objs = [p.pod(a, role) for role in ("sink", "cross")]
    elif stage == "clients":
        bound = p.bind(a, servers)
        objs = [p.pod(a, role, bound) for role in warm.CLIENTS]
        for q in objs:
            c, = q["spec"]["containers"]
            p.need(c["command"][-1] == warm.WIRE, "wire")
            c["command"][-1] = warm.WARM
    else:
        raise ValueError("stage")
    return dict(apiVersion="v1", kind="List", items=objs)


def check(a, d):
    p.scope(a)
    p.need(d["clusterwide"] == [], "clusterwide policies require review")
    p.need(len(d["policies"]) == 8, "network policy count")
    audit.check_policies(a.run, d["policies"])
    wanted = {q["metadata"]["namespace"]:q for q in denies(a)}
    for q in d["cilium"]:
        m = q["metadata"]
        expected = wanted.pop(m["namespace"])
        p.need(q["kind"] == expected["kind"] and q["apiVersion"] == expected["apiVersion"]
               and m["name"] == expected["metadata"]["name"] and m["labels"][p.RUN] == a.run
               and m["uid"] and m["resourceVersion"] and not m.get("deletionTimestamp")
               and q["spec"] == expected["spec"] and not q.get("specs"), "CNP drift")
    p.need(not wanted, "missing CNP")
    pins = []
    for q in d["policies"] + d["cilium"]:
        m = q["metadata"]
        pins.append((m["namespace"],m["name"],m["uid"],m.get("generation"),q["spec"]))
    p.need(len({r[2] for r in pins}) == 10, "duplicate UID")
    return p.hash_value(sorted(pins))


def verify(a, d):
    result = audit.verify(a.run, d)
    try:
        before = check(a, d["before"])
        p.need(before == check(a, d), "policy changed")
        for rows in (d["before"]["accounts"], d["accounts"]):
            p.need(len(rows) == 2, "account count")
        def sas(rows):
            return sorted((v["metadata"]["namespace"],v["metadata"]["uid"]) for v in rows)
        p.need(sas(d["before"]["accounts"]) == sas(d["accounts"]), "accounts changed")
        result["fence_sha256"] = before
        result["pod_snapshot_sha256"] = warm.snapshot(a, d)
        for role in warm.CLIENTS:
            log = audit.rows(d[role])
            first = log[0]
            p.need(first["archive_run"] == a.run+"-warm" and first["wait_ns"] == warm.WAIT_NS
                   and log[1]["start"] - first["mono"] >= warm.WAIT_NS, "warm-up")
            p.need(all(n["start"] >= m["mono"] for m,n in zip(log,log[1:-1])), "sample order")
            p.need(log[-1]["violations"] == log[-1]["unknown"] == 0, "client summary")
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        result["errors"].append("fence-identity-or-timing")
        if result["control"] != "FAIL":
            result["control"] = "INCONCLUSIVE"
    result["scope"] = "benign TCP observations only"
    result["historical_approved"] = False
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("namespaces","fence","probe","clients","check","verify"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--nodes", nargs=2, required=True)
    parser.add_argument("--registry", required=True)
    args = parser.parse_args()
    state = None
    if args.stage in ("clients", "check", "verify"):
        state = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"), object_pairs_hook=audit.objpairs)
    if args.stage == "check":
        output = {"fence_sha256":check(args, state), "historical_approved":False}
    elif args.stage == "verify":
        output = verify(args, state)
    else:
        output = manifest(args, args.stage, state)
    print(json.dumps(output, sort_keys=True, separators=(",",":")))
    raise SystemExit(0 if output.get("control","PASS") == "PASS" else 2)
