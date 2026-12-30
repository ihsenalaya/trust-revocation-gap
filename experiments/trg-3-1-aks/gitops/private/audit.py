#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Qualification privée AKS. GET exclusivement. Aucune découverte de cible."""
import base64
import calendar
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
import zlib

CAMPAIGN = "trg31aks-19d3b7b-261229"
NS = "trg-aks-system"
SYSTEM = "kube-system"
SERVICE = "10.186.0.1"
IMAGE = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
VERSION = r"v1[.]35[.]10(?:[+-][A-Za-z0-9._+-]{1,48})?"
UUID = r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
SEC = 10**9
MAX = 4096
MAX_RAW = 24576
SLOTS = {
    "daemonsets": ("cilium", "cilium-envoy"),
    "deployments": ("cilium-operator", "hubble-relay", "hubble-ui"),
    "services": ("hubble-peer", "hubble-relay"),
}
ACCESS = {
    "system": "/api/v1/namespaces/" + SYSTEM,
    "local": "/api/v1/namespaces/" + NS,
    "server": "/version",
    "nodes": "/api/v1/nodes?limit=3",
}
for kind, names in SLOTS.items():
    for name in names:
        base = "/api/v1/" if kind == "services" else "/apis/apps/v1/"
        ACCESS[kind + "/" + name] = base + "namespaces/kube-system/" + kind + "/" + name
FLAGS = ("Ready", "MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable")
IDS = ("name", "uid", "provider", "system", "machine", "boot")
ERRORS = ("config", "window", "identity", "api", "incomplete", "invalid", "size", "format")


class Reject(ValueError):
    pass


def need(ok, reason="invalid"):
    if not ok:
        raise Reject(reason)


def number(n, low=0, high=2**63 - 1):
    return type(n) is int and low <= n <= high


def sha(b):
    return hashlib.sha256(b).hexdigest()


def key(s):
    return sha(s.encode("utf-8"))


def pack(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def pairs(items):
    o = dict(items)
    need(len(o) == len(items), "format")
    return o


def parse(b):
    return json.loads(b, object_pairs_hook=pairs, parse_constant=lambda _: need(False, "format"))


def pin(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) and value != "0"*64


def ident(value):
    need(re.fullmatch(UUID, value) and value.strip("0-"), "identity")
    return key(value)


def validate(cfg):
    import ipaddress
    pins = ("ca_sha256", "cluster_uid_sha256", "node_scope_sha256", "code_sha256")
    need(set(cfg) == {"schema", "campaign", "revision", "session", "opens_ns", "expires_ns",
                      "api_private", "system_uid_sha256", "namespace_uid_sha256", *pins}, "config")
    need(cfg["schema"] == "trg.aks.private/1" and cfg["campaign"] == CAMPAIGN and
         re.fullmatch("[0-9a-f]{40}", cfg["revision"]) and cfg["revision"].strip("0") and
         re.fullmatch("[0-9a-f]{20}", cfg["session"]) and cfg["session"].strip("0") and
         number(cfg["opens_ns"], 1) and number(cfg["expires_ns"], 1) and
         90*SEC <= cfg["expires_ns"]-cfg["opens_ns"] <= 900*SEC and
         all(pin(cfg[n]) for n in pins), "config")
    ip = ipaddress.IPv4Address(cfg["api_private"])
    need(str(ip) == cfg["api_private"] and ip in ipaddress.IPv4Network("10.182.0.0/24")
         and 4 <= int(ip) % 256 <= 254, "config")
    sysuid, local = cfg["system_uid_sha256"], cfg["namespace_uid_sha256"]
    need((sysuid is None and local is None) or (pin(sysuid) and pin(local) and sysuid != local), "config")
    return cfg


def encode(data):
    raw = pack(data)
    need(len(raw) <= MAX_RAW, "size")
    msg = "TRGRO1." + base64.urlsafe_b64encode(zlib.compress(raw, 9)).decode() + "." + sha(raw) + ".END"
    need(len(msg) <= MAX, "size")
    return msg


def decode(msg):
    need(type(msg) is str and 0 < len(msg) <= MAX and msg.isascii(), "format")
    head, body, pin_, tail = msg.split(".")
    need(head == "TRGRO1" and tail == "END" and pin(pin_), "format")
    compressed = base64.b64decode(body, altchars=b"-_", validate=True)
    need(base64.urlsafe_b64encode(compressed).decode() == body, "format")
    stream = zlib.decompressobj()
    raw = stream.decompress(compressed, MAX_RAW+1)
    need(len(raw) <= MAX_RAW and stream.eof and not stream.unused_data and not stream.unconsumed_tail
         and sha(raw) == pin_, "format")
    data = parse(raw)
    need(pack(data) == raw, "format")
    return data


class Reader:
    def __init__(self, cfg):
        ca = Path("/api/ca.crt").read_bytes()
        need(sha(ca) == cfg["ca_sha256"] and os.environ["KUBERNETES_SERVICE_HOST"] == SERVICE
             and os.environ["KUBERNETES_SERVICE_PORT"] == "443", "identity")
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_verify_locations(cadata=ca.decode("ascii"))

    def get(self, slot):
        path = ACCESS[slot]
        token = Path("/api/token").read_text(encoding="ascii").strip()
        need(0 < len(token) < 32768 and not any(c.isspace() for c in token), "identity")
        conn = http.client.HTTPSConnection(SERVICE, 443, timeout=2, context=self.ctx)
        try:
            conn.request("GET", path, headers={"Accept": "application/json", "Authorization": "Bearer "+token})
            resp = conn.getresponse()
            raw = resp.read(1048577)
            need(len(raw) <= 1048576 and resp.status in (200, 403, 404) and
                 resp.getheader("Content-Type", "").split(";")[0] == "application/json", "api")
            return resp.status, parse(raw)
        finally:
            conn.close()


def stamp():
    return [time.monotonic_ns(), time.time_ns(), time.monotonic_ns()]


def resource(reply, kind, name=None):
    need(reply["kind"] == kind and reply["apiVersion"] == (
         "apps/v1" if kind in ("DaemonSet", "Deployment") else "v1"), "api")
    meta = reply["metadata"]
    need(not meta.get("deletionTimestamp") and (not name or name == meta["name"]), "identity")
    return meta


def safe(value, pattern):
    need(type(value) is str and re.fullmatch(pattern, value))
    return value


def node(obj, cfg):
    meta = resource(obj, "Node")
    status = obj["status"]
    info, spec, labels = status["nodeInfo"], obj["spec"], meta["labels"]
    provider = spec["providerID"]
    match = re.fullmatch(r"azure:///subscriptions/("+UUID+r")/resourcegroups/([a-z0-9_.()-]{1,90})"
                         r"/providers/microsoft[.]compute/virtualmachinescalesets/[a-z0-9_-]+/virtualmachines/[0-9]+",
                         provider.lower())
    need(match and key(match[1]+"/"+match[2]) == cfg["node_scope_sha256"], "identity")
    need(labels["kubernetes.azure.com/agentpool"] == "system" and info["architecture"] == "amd64" and
         info["operatingSystem"] == "linux" and labels["node.kubernetes.io/instance-type"] == "Standard_D4as_v7",
         "identity")
    conditions = {c["type"]: c for c in status["conditions"]}
    need(len(conditions) == len(status["conditions"]), "incomplete")
    flags = {k: c["status"] for k, c in conditions.items() if k in FLAGS or k.endswith("Pressure")}
    heartbeat = conditions["Ready"]["lastHeartbeatTime"]
    when = calendar.timegm(time.strptime(heartbeat, "%Y-%m-%dT%H:%M:%SZ"))
    machine = safe(info["machineID"], "[a-fA-F0-9-]{32,36}")
    need(machine.strip("0-") and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", meta["name"]), "identity")
    out = dict(name=key(meta["name"]), uid=ident(meta["uid"]), provider=key(provider),
               system=ident(info["systemUUID"]), machine=key(machine), boot=ident(info["bootID"]),
               kubelet=info["kubeletVersion"], runtime=info["containerRuntimeVersion"],
               kernel=info["kernelVersion"], os=info["osImage"], flags=flags, heartbeat_s=when,
               cordon=spec.get("unschedulable", False))
    for k in ("capacity", "allocatable"):
        out[k] = {r: status[k][r] for r in ("cpu", "memory", "ephemeral-storage", "pods")}
    validate_node(out)
    return out


def units(resource_, s):
    if resource_ == "cpu":
        m = re.fullmatch(r"([0-9]{1,8})(m?)", s)
        need(m)
        return int(m[1]) * (1 if m[2] else 1000)
    if resource_ == "pods":
        return int(safe(s, "[0-9]{1,4}"))
    m = re.fullmatch(r"([0-9]{1,17})([KMGT]i?|k|m)?", s)
    need(m)
    power = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40,
             "k": 1000, "K": 1000, "M": 10**6, "G": 10**9, "T": 10**12}
    # Kubernetes emits ephemeral-storage in milli-bytes on some kubelets.
    return int(m[1]) // 1000 if m[2] == "m" else int(m[1])*power.get(m[2], 1)


def validate_node(n):
    need(set(n) == {*IDS, "kubelet", "runtime", "kernel", "os", "flags", "heartbeat_s",
                    "cordon", "capacity", "allocatable"} and all(pin(n[k]) for k in IDS))
    safe(n["kubelet"], r"v[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._+-]{0,48}")
    safe(n["runtime"], r"containerd://[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._+-]{0,48}")
    safe(n["kernel"], r"[0-9][a-zA-Z0-9+_.-]{1,86}")
    safe(n["os"], r"Ubuntu [0-9]{2}\.[0-9.]{2,9}( LTS)?")
    need(number(n["heartbeat_s"], 1) and type(n["cordon"]) is bool)
    need(set(FLAGS[:4]) <= set(n["flags"]) and all(
         (k in FLAGS or re.fullmatch("[A-Za-z]{1,24}Pressure", k)) and v in ("True", "False", "Unknown")
         for k,v in n["flags"].items()), "incomplete")
    for field in ("capacity", "allocatable"):
        need(set(n[field]) == {"cpu", "memory", "ephemeral-storage", "pods"})
    for k, cap in n["capacity"].items():
        need(0 < units(k, n["allocatable"][k]) <= units(k, cap) < 2**63)


def component(slot, code, obj):
    plural, name = slot.split("/")
    kind = {"daemonsets": "DaemonSet", "deployments": "Deployment", "services": "Service"}[plural]
    if code in (403, 404):
        need(obj["kind"] == "Status" and obj["code"] == code and obj["reason"] ==
             ("Forbidden" if code == 403 else "NotFound"), "api")
        if code == 404:
            need(obj["details"]["name"] == name and obj["details"]["kind"] == plural, "api")
        return {"code": code}
    need(code == 200, "api")
    meta = resource(obj, kind, name)
    need(meta["namespace"] == SYSTEM, "identity")
    out = dict(code=200, uid=ident(meta["uid"]))
    if kind == "Service":
        return out
    st, spec = obj.get("status", {}), obj["spec"]
    ds = kind == "DaemonSet"
    image_set = sorted(c["image"] for c in spec["template"]["spec"]["containers"])
    need(image_set and all(type(i) is str and i for i in image_set))
    # No registry path, repository, untrusted tag or arbitrary container name in reports.
    versions = sorted(m[1] for image in image_set if
                      (m := re.search(r":(v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4})(?:@sha256:[a-f0-9]{64})?$", image)))
    out.update(generation=meta["generation"], observed=st.get("observedGeneration", 0),
               images=sha(pack(image_set)), versions=versions,
               desired=st.get("desiredNumberScheduled", 0) if ds else spec["replicas"],
               ready=st.get("numberReady" if ds else "readyReplicas", 0),
               updated=st.get("updatedNumberScheduled" if ds else "updatedReplicas", 0),
               available=st.get("numberAvailable" if ds else "availableReplicas", 0),
               current=st.get("currentNumberScheduled" if ds else "replicas", 0),
               misplaced=st.get("numberMisscheduled", 0) if ds else 0)
    validate_component(slot, out)
    return out


def validate_component(slot, row):
    code = row["code"]
    need(number(code) and code in (200, 403, 404))
    if code != 200:
        need(set(row) == {"code"})
        return
    need(pin(row["uid"]))
    if slot.startswith("services/"):
        need(set(row) == {"code", "uid"})
        return
    counters = ("generation", "observed", "desired", "ready", "updated", "available", "current", "misplaced")
    need(set(row) == {"code", "uid", "images", "versions", *counters} and pin(row["images"]) and
         all(number(row[k]) for k in counters) and row["generation"] > 0 and
         type(row["versions"]) is list and all(re.fullmatch(r"v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}", v)
                                              for v in row["versions"]))


def project(slot, code, obj, cfg):
    if "/" in slot:
        return component(slot, code, obj)
    need(code == 200, "api")
    if slot in ("system", "local"):
        meta = resource(obj, "Namespace", SYSTEM if slot == "system" else NS)
        uid = ident(meta["uid"])
        field = "system_uid_sha256" if slot == "system" else "namespace_uid_sha256"
        need(obj["status"]["phase"] == "Active" and cfg[field] in (None, uid), "identity")
        return uid
    if slot == "server":
        return safe(obj["gitVersion"], r"v[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._+-]{0,48}")
    need(slot == "nodes" and obj["kind"] == "NodeList" and obj["apiVersion"] == "v1" and
         not obj["metadata"].get("continue") and obj["metadata"].get("remainingItemCount", 0) == 0 and
         len(obj["items"]) == 2, "incomplete")
    # Kubernetes commonly omits kind/apiVersion on typed NodeList items.
    nodes = [node({"kind":"Node", "apiVersion":"v1", **n}, cfg) for n in obj["items"]]
    return sorted(nodes, key=lambda n: n["uid"])


def collect(cfg, pod_uid, reader, clock=stamp):
    validate(cfg)
    report = dict(schema="trg.aks.private.report/1", config_sha256=sha(pack(cfg)),
                  pod_uid_sha256=ident(pod_uid), rounds=[], error=None)
    for _ in range(2):
        sample = dict(before=clock(), reads={})
        report["rounds"].append(sample)
        for slot in ACCESS:
            try:
                need(cfg["opens_ns"] <= clock()[1] < cfg["expires_ns"], "window")
                code, obj = reader.get(slot)
                sample["reads"][slot] = project(slot, code, obj, cfg)
            except Exception as exc:
                reason = str(exc) if isinstance(exc, Reject) else "invalid" if isinstance(
                    exc, (ValueError, KeyError, TypeError)) else "api"
                report["error"] = [slot, reason if reason in ERRORS else "invalid"]
                break
        sample["after"] = clock()
        if report["error"]:
            break
    return report


def good_node(n, before, after):
    flags = n["flags"]
    return bool(re.fullmatch(VERSION, n["kubelet"]) and n["os"].startswith("Ubuntu 24.04")
                and not n["cordon"] and flags["Ready"] == "True"
                and all(v == "False" for k,v in flags.items() if k != "Ready")
                and units("cpu", n["capacity"]["cpu"]) == 4000 and n["capacity"]["pods"] == "110"
                and after//SEC-600 <= n["heartbeat_s"] <= before//SEC+5)


def ready(app):
    return app["code"] == 200 and app["generation"] == app["observed"] and app["misplaced"] == 0 and (
        app["desired"] == app["ready"] == app["updated"] == app["available"] == app["current"] > 0)


def summary(cfg, report, pod_pin):
    validate(cfg)
    need(set(report) == {"schema", "config_sha256", "pod_uid_sha256", "rounds", "error"} and
         report["schema"] == "trg.aks.private.report/1" and report["config_sha256"] == sha(pack(cfg)) and
         pin(pod_pin) and pod_pin == report["pod_uid_sha256"], "identity")
    rounds = report["rounds"]
    need(report["error"] is None and type(rounds) is list and len(rounds) == 2, "incomplete")
    states, healthy, components = [], [], []
    prev = None
    for sample in rounds:
        need(set(sample) == {"before", "after", "reads"} and set(sample["reads"]) == set(ACCESS), "incomplete")
        for t in (sample["before"], sample["after"]):
            need(type(t) is list and len(t) == 3 and all(number(i, 1) for i in t) and
                 cfg["opens_ns"] <= t[1] < cfg["expires_ns"] and 0 <= t[2]-t[0] <= 20_000_000, "window")
            if prev:
                need(t[0] >= prev[2] and t[1] >= prev[1] and
                     abs((t[1]-prev[1])-(t[0]-prev[0])) <= 100_000_000, "window")
            prev = t
        need(sample["before"][2] < sample["after"][0], "window")
        reads = sample["reads"]
        need(pin(reads["system"]) and pin(reads["local"]) and reads["system"] != reads["local"] and
             cfg["system_uid_sha256"] in (None, reads["system"]) and
             cfg["namespace_uid_sha256"] in (None, reads["local"]), "identity")
        safe(reads["server"], r"v[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._+-]{0,48}")
        nodes = reads["nodes"]
        need(type(nodes) is list and len(nodes) == 2 and nodes[0]["uid"] < nodes[1]["uid"], "identity")
        for n in nodes:
            validate_node(n)
        need(all(nodes[0][f] != nodes[1][f] for f in IDS), "identity")
        healthy.append(sum(good_node(n, sample["before"][1], sample["after"][1]) for n in nodes))
        apps = {name: r for name,r in reads.items() if "/" in name}
        for name, row in apps.items():
            validate_component(name, row)
        uids = [r["uid"] for r in apps.values() if r["code"] == 200]
        need(len(uids) == len(set(uids)), "identity")
        components.append(apps)
        states.append({**reads, "nodes": [{k:v for k,v in n.items() if k != "heartbeat_s"} for n in nodes]})
    need(prev[2]-rounds[0]["before"][0] <= 60*SEC, "window")
    boot_changed = sorted(n["uid"] for n in states[1]["nodes"] if any(
        p["uid"] == n["uid"] and p["boot"] != n["boot"] for p in states[0]["nodes"]))
    platform = all(re.fullmatch(VERSION, r["server"]) for r in states)
    cilium = all(ready(row["daemonsets/cilium"]) and row["daemonsets/cilium"]["desired"] == 2
                 for row in components)
    visible = all(r["code"] != 403 for apps in components for r in apps.values())
    stable = states[0] == states[1]
    pinned = cfg["system_uid_sha256"] is not None
    return dict(schema="trg.aks.private.summary/1", session=cfg["session"], revision=cfg["revision"],
                report_sha256=sha(pack(report)), inventory_only=not pinned,
                healthy_per_round=healthy, nodes_per_round=2, stable=stable, observed_version_ok=platform,
                changed_boot_for_uid=boot_changed, named_queries_authorized=visible,
                cilium_daemonset_current=cilium, hubble_event_visibility="unmeasured",
                status_consistent=bool(pinned and platform and healthy == [2,2] and stable and visible and cilium),
                workload_authorized=False)


def record(report):
    try:
        msg = encode(report)
        full = True
    except Reject:
        msg = encode({"schema":"trg.aks.private.refusal/1", "reason":"size", "report_sha256":sha(pack(report))})
        full = False
    print(msg, flush=True)
    with Path("/dev/termination-log").open("wb") as file:
        need(file.write(msg.encode("ascii")) == len(msg), "size")
    return full


def main():
    report = {"schema":"trg.aks.private.refusal/1", "reason":"invalid"}
    ok = False
    try:
        cfg = validate(parse(os.environ["TRG_CONFIG"]))
        need(cfg["opens_ns"] <= time.time_ns() <= cfg["expires_ns"]-60*SEC, "window")
        pod = os.environ["POD_UID"]
        report = collect(cfg, pod, Reader(cfg))
        summary(cfg, report, ident(pod))
        ok = True
    except Exception as exc:
        if "reason" in report and isinstance(exc, Reject) and str(exc) in ERRORS:
            report["reason"] = str(exc)
    return 0 if record(report) and ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(1)
