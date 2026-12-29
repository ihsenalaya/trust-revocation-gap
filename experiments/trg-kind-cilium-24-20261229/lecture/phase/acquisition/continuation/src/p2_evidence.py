"""Offline checks for records from the Hubble socket of the target Cilium agent."""
import calendar
import datetime
import hashlib
import json
import re
from .p2 import NS, PORT, require

AGENT = "quay.io/cilium/cilium:v1.20.6@sha256:1c74d06a0214bb81b427a4b1f975834664348aad8519b0a1b070b90a0db6fee7"
OPERATOR = "quay.io/cilium/operator-generic:v1.20.6@sha256:f921e4fa5085f5b9f4d58778e41abe523c67ddc06903968c28554506fb37ad6c"


def utc(s):
    """RFC3339 to integer ns. Hubble protobuf timestamps omit trailing zeros."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|\+00:00)", s)
    require(m, "bad UTC timestamp")
    base = datetime.datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(base.timetuple()) * NS + int((m[2] or "").ljust(9, "0"))


def hashed(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def field(obj, key, default=None):
    first, *rest = key.split("_")
    return obj.get(key, obj.get(first + "".join(k.title() for k in rest), default))


def labels(items):
    result = {}
    for item in items:
        if isinstance(item, dict):
            if item.get("source") != "k8s":
                continue
            key, value = item["key"], item["value"]
        elif item.startswith("k8s:") and "=" in item:
            key, value = item[4:].split("=", 1)
        else:
            continue
        if key.startswith("io.cilium.k8s.policy."):
            short = key.split(".")[-1]
            require(short not in result, "duplicate rule label")
            result[short] = value
    return result


def same_rule(row, meta, need_uid=True):
    label = labels(row.get("labels",row.get("Labels",[])))
    expected = {"name":meta["name"], "namespace":meta["namespace"], "uid":meta["uid"],
                "derived-from":"NetworkPolicy"}
    if need_uid and "uid" not in label:
        return False
    if row.get("uid",meta["uid"]) != meta["uid"]:
        return False
    for key in ("name", "namespace", "kind"):
        tag = "derived-from" if key == "kind" else key
        if key in row and row[key] != expected[tag]:
            return False
    return all(label.get(k, row.get("kind" if k == "derived-from" else k)) == v
               for k, v in expected.items() if need_uid or k != "uid" or k in label)


from .binding24 import realization as independent, bracket

def packet(raw, ids, ns, node):
    """The observer is local to the destination node. Never infer a UID from an IP alone."""
    f = raw.get("flow", raw)
    src, dst = ids["client"], ids["target"]
    for end, pod in ((f["source"], src), (f["destination"], dst)):
        require(end["namespace"] == ns and field(end, "pod_name") == pod["name"], "wrong endpoint")
        require(field(end, "pod_uid", pod["uid"]) == pod["uid"], "wrong pod UID")
    require(field(f, "node_name", field(raw, "node_name", "")).split("/")[-1] == node,
            "wrong observer node")
    ip = f.get("IP", f.get("ip"))
    tcp = f["l4"].get("TCP", f["l4"].get("tcp"))
    port = field(tcp, "source_port")
    require(ip["source"] == src["ip"] and ip["destination"] == dst["ip"] and
            field(tcp, "destination_port") == PORT and type(port) is int and 0 < port < 65536,
            "wrong connection")
    t = utc(f["time"])
    if "flow" in raw and raw.get("time"):
        require(utc(raw["time"]) == t, "inconsistent Hubble times")
    return f, t, port


def verdicts(events, samples, initial, ns, policy, t0, window=60*NS, *, lifecycle=None):
    ids = initial["identities"]
    target = ids["target"]
    evidence, seen, dropped, forwards = [], {}, [], []
    conflicts = set()
    counts = dict(rejected=0, duplicate=0, unsupported=0, independent_valid=0,
                  independent_rejected=0, direct=0, independent=0)
    for sample in samples:
        try:
            proof=independent(sample,policy,ids,ns)
            evidence.append((sample["start_ns"],sample["end_ns"],proof,hashed(sample)))
            if policy:counts["independent_valid"]+=1
        except (TypeError, KeyError, ValueError, AttributeError, IndexError):
            evidence.append(None)
            if policy:counts["independent_rejected"]+=1
    total_forward=0
    for raw in events:
        try:
            f, t, port = packet(raw, ids, ns, target["node"])
            if not t0[1] < t <= t0[0]+window:
                continue
            digest = hashed(f)
            event_id = f.get("uuid") or "sha256:"+digest
            if event_id in seen:
                if seen[event_id] != digest:
                    conflicts.add(event_id)
                    raise ValueError("inconsistent event UUID")
                counts["duplicate"] += 1
                continue
            seen[event_id] = digest
            if f["verdict"] == "FORWARDED":
                total_forward+=1
                if not policy:
                    bracket(t,f,evidence)
                forwards.append(dict(time_ns=t, source_port=port, raw_event_id=event_id))
                continue
            if f["verdict"] != "DROPPED":
                continue
            dropped.append(event_id)
            require(policy and field(f, "traffic_direction") == "INGRESS" and
                    field(f, "drop_reason_desc") == "POLICY_DENIED" and
                    field(f, "drop_reason", 133) == 133, "not a policy denial")
            rules = field(f, "ingress_denied_by", [])
            meta = policy["metadata"]
            require(not rules or (len(rules)==1 and same_rule(rules[0], meta, False)),
                    "wrong policy or ambiguous labels")
            require(not field(f, "egress_denied_by", []), "inconsistent direction")
            a,b=bracket(t,f,evidence)
            require(lifecycle and lifecycle[0]<=a[0] and b[1]<=lifecycle[1],"policy interval")
            proof_ids=[a[3],b[3]]
            method="direct" if rules and same_rule(rules[0],meta) else "independent"
            counts[method] += 1
            counts.setdefault("events", []).append(dict(raw_event_id=event_id, raw_sha256=digest,
                method=method, independent_sha256=proof_ids, source_ip=ids["client"]["ip"],
                source_port=port, dest_ip=target["ip"], dest_port=PORT, source_uid=ids["client"]["uid"],
                dest_uid=target["uid"], protocol="TCP", direction="INGRESS", policy_uid=meta["uid"],
                reason="POLICY_DENIED", verdict="DROPPED", utc_ns=[t,t]))
        except (TypeError, KeyError, ValueError, AttributeError, IndexError):
            counts["rejected"] += 1
    if conflicts:
        counts["events"] = [v for v in counts.get("events",[]) if v["raw_event_id"] not in conflicts]
        forwards = [v for v in forwards if v["raw_event_id"] not in conflicts]
        for k in ("direct","independent"):
            counts[k] = sum(v["method"]==k for v in counts["events"])
    counts.update(forwarded=total_forward, dropped=len(dropped),uuid_conflicts=len(conflicts))
    return counts.pop("events", []), forwards, counts
