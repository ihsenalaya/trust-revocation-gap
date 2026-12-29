"""Bornes locales et entre deux nœuds. Ce module n'ouvre aucune connexion."""
import hashlib
import hmac
import ipaddress
import json
import re
import struct
import time

IMAGE = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
CAMPAIGN = "trg31aks-19d3b7b-261229"
NS = "trg-aks-system"
N, STEP, TOL, MAX = 481, 250000000, 50000000, 5000000
SECOND = 1000000000
PIN = "[a-f0-9]{64}"
IDENTITY = ("uid", "provider", "system", "machine", "boot")


class Reject(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Reject(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pack(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def signed(key, payload):
    need(type(key) is bytes and len(key) == 32, "key")
    return dict(body=payload, tag=hmac.digest(key, pack(payload), "sha256").hex())


def authentic(key, envelope):
    need(set(envelope) == {"body", "tag"} and type(envelope["tag"]) is str and
         hmac.compare_digest(envelope["tag"], signed(key, envelope["body"])["tag"]), "auth")
    return envelope["body"]


def stamp():
    return [time.monotonic_ns(), time.clock_gettime_ns(time.CLOCK_REALTIME), time.monotonic_ns()]


def evidence_name(cfg):
    return "nc-" + cfg["session"]


def inventory(cfg):
    need(set(cfg) == {"schema","campaign","session","batch","image","opens_ns","expires_ns",
                      "plan_sha256","cluster_id_sha256","ca_sha256","kube_system_uid_sha256",
                      "namespace_uid_sha256","code_sha256","storage_sha256","api_service",
                      "api_private","nodes"}, "fields")
    need(cfg["schema"] == "trg.aks.nodecheck/1" and cfg["campaign"] == CAMPAIGN and
         re.fullmatch("[a-f0-9]{20}", cfg["session"]) and type(cfg["batch"]) is int and
         cfg["batch"] > 0 and cfg["image"] == IMAGE, "scope")
    for field in ("plan_sha256", "cluster_id_sha256", "ca_sha256", "kube_system_uid_sha256",
                  "namespace_uid_sha256", "code_sha256", "storage_sha256"):
        need(re.fullmatch(PIN, cfg[field]) and cfg[field] != "0"*64, "pin")
    need(type(cfg["opens_ns"]) is int and type(cfg["expires_ns"]) is int and
         180*SECOND <= cfg["expires_ns"]-cfg["opens_ns"] <= 900*SECOND, "validity")
    need(cfg["api_service"] == "10.186.0.1" and
         ipaddress.IPv4Address(cfg["api_private"]) in ipaddress.IPv4Network("10.182.0.0/24"), "api")
    need(set(cfg["nodes"]) == {"a", "b"}, "roles")
    for node in cfg["nodes"].values():
        need(re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?", node["name"]), "node_name")
        for field in IDENTITY:
            need(re.fullmatch(PIN, node[field]) and node[field] != "0"*64, "node_pin")
        need(set(node) == {"name","os","runtime","kernel","kubelet",*IDENTITY} and
             re.fullmatch(r"Ubuntu 24[.]04[.0-9 LTS]*", node["os"]) and
             re.fullmatch(r"containerd://[0-9a-zA-Z.+_-]{1,80}", node["runtime"]) and
             re.fullmatch(r"[a-zA-Z0-9_.+-]{1,120}", node["kernel"]) and
             re.fullmatch(r"v1[.]35[.]10(?:[-+][0-9a-zA-Z.+_-]+)?", node["kubelet"]), "platform")
    for field in ("name", *IDENTITY):
        need(cfg["nodes"]["a"][field] != cfg["nodes"]["b"][field], "same_host")
    return cfg


def btf(header, size):
    need(len(header) == 24, "btf_missing")
    magic, version, flags, base, off, types, strings, length = struct.unpack("<HBBIIIII", header)
    need(magic == 0xEB9F and version == 1 and flags == 0 and base >= 24 and types > 0 and
         off+types <= strings and length > 0 and base+strings+length <= size, "btf_invalid")


def node_status(node, expected):
    info, meta = node["status"]["nodeInfo"], node["metadata"]
    raw = dict(uid=meta["uid"], provider=node["spec"]["providerID"], system=info["systemUUID"],
               machine=info["machineID"], boot=info["bootID"])
    need(raw["provider"].lower().startswith("azure:///subscriptions/") and
         all(isinstance(s, str) and s and s.strip("0-") for s in raw.values()), "node_ids")
    ids = {k: sha(v.encode()) for k, v in raw.items()}
    platform = dict(os=info["osImage"], kernel=info["kernelVersion"], kubelet=info["kubeletVersion"],
                    runtime=info["containerRuntimeVersion"])
    need(meta["name"] == expected["name"] and info["architecture"] == "amd64" and
         info["operatingSystem"] == "linux" and not meta.get("deletionTimestamp") and
         not node["spec"].get("unschedulable") and int(node["status"]["capacity"]["pods"]) == 110 and
         all(expected[k] == v for k, v in {**ids, **platform}.items()), "node_drift")
    conditions = node["status"]["conditions"]
    flags = {v["type"]: v["status"] for v in conditions}
    need(len(conditions) == len(flags), "conditions")
    return dict(ids=ids, platform=platform, flags=flags)


def health(read):
    flags = read["flags"]
    need(flags.get("Ready") == "True" and flags.get("NetworkUnavailable","False") == "False" and
         all(flags.get(k) == "False" for k in ("DiskPressure","MemoryPressure","PIDPressure")) and
         all(v == "False" for k,v in flags.items() if k.endswith("Pressure")), "pressure")
    need(set(read["psi"]) == {"cpu","memory","io"} and
         all(type(i) is int and i >= 0 for i in read["psi"].values()), "psi")


def local_bounds(cfg, report, role):
    need(report["role"] == role and report["inventory_sha256"] == sha(pack(cfg)) and
         report["complete"] is True and not report["errors"], "partial")
    system = report["system"]
    expected = cfg["nodes"][role]
    need(system["boot"] == expected["boot"] and system["v2"] is True and
         system["timens_offset_ns"] == 0 and system["btf_size"] > 24 and
         re.fullmatch(PIN, system["btf_sha256"]) and
         set(system["controllers"]) >= {"cpu","memory","pids"}, "kernel")
    btf(bytes.fromhex(system["btf_header"]), system["btf_size"])
    frames = report["frames"]
    need(len(frames) == N, "readings")
    lo, hi, prev, prev_end = None, None, None, -1
    for i, row in enumerate(frames):
        need(type(row["seq"]) is int and row["seq"] == i, "order")
        for point in (row["first"], row["last"]):
            before, utc, after = point
            need(all(type(v) is int for v in point) and cfg["opens_ns"] <= utc <= cfg["expires_ns"]
                 and 0 <= before <= after and before >= prev_end, "clock_order")
            prev_end = after
            lo = utc-after if lo is None else min(lo,utc-after)
            hi = utc-before if hi is None else max(hi,utc-before)
        now = row["first"][0]
        if prev is not None:
            need(abs(now-prev-STEP) <= TOL, "period")
        need(abs(now-frames[0]["first"][0]-i*STEP) <= TOL, "schedule")
        prev = now
    duration = frames[-1]["first"][0] - frames[0]["first"][2]
    need(duration >= 120*SECOND and hi-lo <= MAX, "clock_span")
    polls = report["health"]
    need(len(polls) >= 2 and polls[0]["end_ns"] <= frames[0]["first"][0] and
         polls[-1]["start_ns"] >= frames[-1]["last"][2], "health_window")
    for index, read in enumerate(polls):
        health(read)
        need(read["ids"] == {k: expected[k] for k in IDENTITY} and
             read["platform"] == {k: expected[k] for k in ("kernel","os","runtime","kubelet")}, "identity")
        need(0 <= read["end_ns"]-read["start_ns"] <= 5*SECOND, "health_latency")
        if index:
            old = polls[index-1]
            need(old["end_ns"] <= read["start_ns"] <= old["start_ns"]+15*SECOND and
                 all(v >= old["psi"][k] for k,v in read["psi"].items()), "health_gap")
    primary = [r["first"] for r in frames]
    core_span = max(t[1]-t[0] for t in primary) - min(t[1]-t[2] for t in primary)
    return dict(offset_min_ns=lo, offset_max_ns=hi, span_ns=hi-lo, primary_span_ns=core_span,
                duration_ns=duration, n=N)


def replay(cfg, reports):
    inventory(cfg)
    checks = {role: local_bounds(cfg, reports[role], role) for role in ("a","b")}
    need(reports["a"]["connection"] == reports["b"]["connection"] and
         re.fullmatch(PIN, reports["a"]["connection"]) and
         reports["a"]["pod_uid_sha256"] != reports["b"]["pod_uid_sha256"], "peer")
    widening = checks["a"]["span_ns"] + checks["b"]["span_ns"]
    bounds = []
    for a,b in zip(reports["a"]["frames"], reports["b"]["frames"], strict=True):
        need(a["peer"] == [b["first"], b["last"]] and b["peer"] == a["first"], "echo")
        t1,t2,t3,t4 = (r[1] for r in (a["first"], b["first"], b["last"], a["last"]))
        lower, upper = t3-t4-widening, t2-t1+widening
        need(lower <= upper and max(abs(lower), abs(upper)) <= MAX, "relative_clock")
        bounds.append((lower, upper))
    low, high = min(k for k,_ in bounds), max(k for _,k in bounds)
    center = (low+high)//2
    corrected = []
    for b,(lo,hi) in zip(reports["b"]["frames"], bounds, strict=True):
        utc = b["first"][1]
        corrected.append([b["seq"], utc-center, utc-high, utc-low, utc-hi, utc-lo])
    return dict(status="QUALIFIED", local=checks, domain="two_distinct_azure_vms",
                reference="A_realtime_not_external_UTC", b_minus_a_ns=[low,high],
                b_correction_ns=-center, max_uncertainty_ns=max(center-low, high-center),
                corrected_b_ns=corrected)
