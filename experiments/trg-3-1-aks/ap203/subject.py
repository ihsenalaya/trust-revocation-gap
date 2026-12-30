# SPDX-License-Identifier: Apache-2.0
"""AP203 observer. discover() returns private routing data. Never journal it.
snapshot() and release_log() return sanitized evidence. Times are brackets
[monotonic ns, UTC ns, monotonic ns]. Inspection is a sequence, not a transaction.
No polling, retries or implicit recovery. Use the same process for the entire trial.
"""
import base64
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import ssl
import threading
import time

_NS = "trg31-ap203"
_K = Path("/var/run/secrets/kubernetes.io/serviceaccount")
_IMAGE = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
_TARGET = "az-target"
_SOURCE = "trustgap-controlled-evidence"
_Q = "trustgap.io/quarantined"
_FENCE = "trustgap-quarantine-az-target"
_LOG = "az-log-return"
_ROLES = ("target", "witness", "client")
_NET = "networking.k8s.io/v1"
_TRG = "trust.trustgap.io/v1alpha1"
_PATH = {
    "pods": ("/api/v1", "pods", "PodList"),
    "rs": ("/apis/apps/v1", "replicasets", "ReplicaSetList"),
    "deployment": ("/apis/apps/v1", "deployments/" + _TARGET, "Deployment"),
    "source": ("/api/v1", "configmaps/" + _SOURCE, "ConfigMap"),
    "ata": ("/apis/" + _TRG, "artifacttrustassessments/" + _TARGET, "ArtifactTrustAssessment"),
    "policies": ("/apis/" + _NET, "networkpolicies", "NetworkPolicyList"),
}
_EXPECT = dict(artifactRef=_IMAGE, workload=dict(kind="Deployment", name=_TARGET, namespace=_NS),
               sources=[dict(type="ControlledEvidence", degradedCeiling="12s", untrustedCeiling="24s")],
               criticality="High", schedulingStrategy="PeriodicUniform", stalenessBudget="1s",
               enforcementPolicy=dict(onDegraded="quarantine", onRevoked="quarantine", onUntrusted="quarantine"))
_lock = threading.Lock()
_pins = {}
_revoked = _recovered = _sent = False


def _stamp():
    return [time.monotonic_ns(), time.time_ns(), time.monotonic_ns()]


def _hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _pin(data):
    return _hash(json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False))


class Refused(ValueError):
    """Only fixed diagnostic codes, never server response bodies or addresses."""


def _need(condition, reason):
    if not condition:
        raise Refused(reason)


def _unique(items):
    result = dict(items)
    _need(len(items) == len(result), "duplicate_field")
    return result


def _credentials():
    _need((_K / "namespace").read_text().strip() == "trg-q1", "collector_namespace")
    jwt = (_K / "token").read_text("ascii").strip()
    _need(len(jwt) < 32768 and re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", jwt), "projection")
    part = jwt.split(".")[1]
    sub = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["sub"]
    _need(sub == "system:serviceaccount:trg-q1:q1-collector", "collector_identity")
    return {"Authorization": "Bearer " + jwt, "Accept": "application/json"}


def _request(conn, headers, events, key, create=False):
    base, suffix, kind = _PATH[key]
    path = base + "/namespaces/" + _NS + "/" + suffix
    method, raw, expected = "GET", None, 200
    if create:
        _need(key == "policies", "post_scope")
        method, kind, expected = "POST", "NetworkPolicy", 201
        path += "?fieldValidation=Strict"
        raw = json.dumps(dict(apiVersion=_NET, kind=kind, metadata=dict(namespace=_NS, name=_LOG),
                              spec=_log_spec()), separators=(",", ":")).encode()
        headers = dict(headers, **{"Content-Type": "application/json"})
    ev = dict(resource=key, verb=method, before=_stamp(), status=None)
    events.append(ev)
    try:
        conn.request(method, path, body=raw, headers=headers)
        response = conn.getresponse()
        ev.update(status=response.status, headers=_stamp())
        _need(response.status == expected, key + "_http_" + str(response.status))
        data = response.read(2**21 + 1)
        _need(len(data) <= 2**21, "oversize")
    finally:
        ev["after"] = _stamp()
    obj = json.loads(data, object_pairs_hook=_unique)
    _need(obj["kind"] == kind and obj["apiVersion"] == base.split("/", 2)[2], "api_identity")
    meta = obj["metadata"]
    _need(meta["resourceVersion"] and not meta.get("continue"), "partial_read")
    # Typed Kubernetes lists may omit TypeMeta for each item. Only infer it
    # after authenticating the API endpoint and exact outer list type.
    if kind.endswith("List"):
        for member in obj["items"]:
            member.setdefault("apiVersion",obj["apiVersion"])
            member.setdefault("kind",kind[:-4])
    ev["rv_sha256"] = _hash(meta["resourceVersion"])
    return obj


def _metadata(obj, version, kind, name):
    m = obj["metadata"]
    _need(obj["kind"] == kind and obj["apiVersion"] == version and m["name"] == name
          and m["namespace"] == _NS and m["uid"] and m["resourceVersion"]
          and not m.get("deletionTimestamp"), "identity_" + kind)
    return m


def _identity(m):
    return dict(uid_sha256=_hash(m["uid"]), rv_sha256=_hash(m["resourceVersion"]))


def _owner(m, parent, kind):
    refs = m.get("ownerReferences") or []
    _need(len(refs) == 1 and refs[0].get("controller") is True
          and refs[0].get("apiVersion") == "apps/v1" and refs[0]["kind"] == kind
          and refs[0]["uid"] == parent["uid"] and refs[0]["name"] == parent["name"], "owner_" + kind)


def _selector(role):
    return {"matchLabels": {"az-role": role}}


def _image(spec):
    apps = spec["containers"]
    _need(len(apps) == 1 and apps[0]["name"] == "measure" and apps[0]["image"] == _IMAGE
          and not spec.get("initContainers") and not spec.get("ephemeralContainers")
          and not spec.get("hostNetwork"), "image_spec")


def _workload(dep, sets, pins):
    d = _metadata(dep, "apps/v1", "Deployment", _TARGET)
    _need(not d.get("ownerReferences") and len(sets) == 1, "workload_count")
    rs = sets[0]
    m = _metadata(rs, "apps/v1", "ReplicaSet", rs["metadata"]["name"])
    _owner(m, d, "Deployment")
    dh = dep["spec"]["selector"]
    h = m["labels"]["pod-template-hash"]
    _need(h and dh == _selector("target") and
          rs["spec"]["selector"] == {"matchLabels": {"az-role": "target", "pod-template-hash": h}},
          "workload_selector")
    for x in (dep, rs):
        t = x["spec"]["template"]
        labels = t["metadata"]["labels"]
        _need(x["spec"]["replicas"] == 1 and labels["az-role"] == "target" and _Q not in labels
              and x["status"].get("readyReplicas") == 1, "workload_not_ready")
        _image(t["spec"])
    _need(rs["spec"]["template"]["metadata"]["labels"]["pod-template-hash"] == h, "rs_hash")
    pins["deployment"] = (d["uid"], d["generation"], _pin(dep["spec"]))
    pins["rs"] = (m["uid"], m["generation"], _pin(rs["spec"]))
    return d, m


def _pods(items, rs, pins):
    _need(len(items) == 3, "pod_count")
    private, evidence = {}, {}
    for pod in items:
        name = pod["metadata"]["name"]
        m = _metadata(pod, "v1", "Pod", name)
        labels = m["labels"]
        role = labels["az-role"]
        _need(role in _ROLES and role not in private, "pod_role")
        quarantine = _Q in labels
        _need(not quarantine or (role == "target" and labels[_Q] == "true"), "foreign_quarantine")
        if role == "target":
            _owner(m, rs, "ReplicaSet")
            _need(labels["pod-template-hash"] == rs["labels"]["pod-template-hash"], "target_hash")
        else:
            _need(name == "az-" + role and not m.get("ownerReferences"), "standalone_pod")
        spec, status = pod["spec"], pod["status"]
        _image(spec)
        live, = status["containerStatuses"]
        _need(status["phase"] == "Running" and live["name"] == "measure" and live["ready"] is True
              and live["restartCount"] == 0 and live.get("containerID")
              and isinstance(live["state"].get("running"), dict)
              and [c["status"] for c in status["conditions"] if c["type"] == "Ready"] == ["True"],
              "pod_not_ready")
        match = re.fullmatch(r"(?:(?:docker-pullable|docker|containerd|cri-o)://)?(?:[^\s@]+@)?"
                             r"(sha256:[a-f0-9]{64})", live["imageID"])
        _need(match, "runtime_digest")
        ip = ipaddress.IPv4Address(status["podIP"])
        _need(ip.is_private and not (ip.is_multicast or ip.is_loopback or ip.is_unspecified
                                     or ip.is_link_local or ip.is_reserved) and spec["nodeName"], "pod_address")
        private[role] = dict(ip=str(ip), uid=m["uid"], node=spec["nodeName"])
        evidence[role] = dict(**_identity(m), ready=True, label=quarantine,
                              container_id_sha256=_hash(live["containerID"]),
                              image_id_sha256=_hash(live["imageID"]), executed_digest=match[1])
        pins[role] = (m["uid"], str(ip), spec["nodeName"], live["containerID"], live["imageID"],
                      _pin({k: v for k, v in labels.items() if k != _Q}))
    _need(all(len({p[k] for p in private.values()}) == 3 for k in ("ip", "uid")), "pod_collision")
    _need(private["target"]["node"] == private["witness"]["node"] != private["client"]["node"],
          "placement")
    _need(len({p["executed_digest"] for p in evidence.values()}) == 1, "mixed_runtime_digests")
    return private, evidence


def _log_spec():
    def peer(namespace, labels):
        return dict(namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name": namespace}),
                    podSelector=dict(matchLabels=labels))
    return dict(podSelector=_selector("target"), policyTypes=["Egress"], egress=[
        {"to": [peer("kube-system", {"k8s-app": "kube-dns"})],
         "ports": [dict(port=53, protocol=proto) for proto in ("TCP", "UDP")]},
        {"to": [peer("trg-q1", {"az-role": "collector"})], "ports": [dict(port=8079, protocol="TCP")]}
    ])


def _baseline_spec(role):
    def peer(namespace, roles):
        return dict(namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name": namespace}),
                    podSelector=dict(matchExpressions=[dict(key="az-role", operator="In", values=roles)]))
    opposite = peer(_NS, ["client"] if role == "witness" else ["target", "witness"])
    service = [dict(port=8080, protocol="TCP")]
    return dict(podSelector=_selector(role), policyTypes=["Ingress", "Egress"],
                ingress=[{"from": [opposite], "ports": service}],
                egress=[_log_spec()["egress"][0],
                        {"to": [peer("trg-q1", ["collector"])], "ports": [dict(port=8079, protocol="TCP")]},
                        {"to": [opposite], "ports": service}])


def _policies(items, pins):
    found = {}
    for item in items:
        name = item["metadata"]["name"]
        m = _metadata(item, _NET, "NetworkPolicy", name)
        spec = item["spec"]
        _need(name not in found and not m.get("ownerReferences"), "policy_collision")
        if name == _FENCE:
            want = dict(podSelector=dict(matchLabels={_Q: "true"}), policyTypes=["Ingress", "Egress"])
            _need(dict({"ingress": [], "egress": []}, **spec) == dict(want, ingress=[], egress=[]),
                  "quarantine_shape")
        elif name == _LOG:
            _need(_LOG in _pins and spec == _log_spec(), "foreign_log_return")
        else:
            _need(name in ("az-client", "az-witness"), "foreign_policy")
            _need(spec == _baseline_spec(name[3:]), "other_policy_shape")
        pins[name] = (m["uid"], _pin(spec))
        found[name] = _identity(m)
    _need({"az-client", "az-witness"} <= set(found), "missing_policy")
    return found


def _scan(conn, headers, events):
    global _pins, _revoked, _recovered
    def read(key):
        return _request(conn, headers, events, key)

    pins = {}
    ata = read("ata")
    a = _metadata(ata, _TRG, "ArtifactTrustAssessment", _TARGET)
    _need(not a.get("ownerReferences") and ata["spec"] == _EXPECT and a["generation"] > 0, "ata_spec")
    status = ata.get("status") or {}
    state, action = status.get("trustState", "Unknown"), status.get("currentEnforcementAction", "")
    _need(state in ("Unknown", "TRUSTED", "REVOKED", "DEGRADED", "UNTRUSTED")
          and action in ("", "quarantine"), "ata_status")
    pins["ata"] = (a["uid"], a["generation"])
    src = read("source")
    cm = _metadata(src, "v1", "ConfigMap", _SOURCE)
    values = src["data"]
    _need(not cm.get("ownerReferences") and not src.get("binaryData") and
          values.get("phase") == "ap203", "source_owner")
    pins["source"] = cm["uid"]
    key_pin = None
    if len(values) != 1:
        _need(set(values) == {"phase", "baseURL", "trustedPublicKeyB64"} and
              re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", values["baseURL"]) and
              len(base64.b64decode(values["trustedPublicKeyB64"], validate=True)) == 32, "source_config")
        key_pin = _hash(values["trustedPublicKeyB64"])
        pins["source_key"] = _pin(values)
    d, rs = _workload(read("deployment"), read("rs")["items"], pins)
    private, pods = _pods(read("pods")["items"], rs, pins)
    policies = _policies(read("policies")["items"], pins)
    target = pods["target"]
    rule = policies.get(_FENCE, {})
    if not _pins:
        _need(not rule and not target["label"], "already_quarantined")
    else:
        for name, identity in _pins.items():
            if name == _FENCE and name not in pins:
                # A genuine disappearance is an observation. Never adopt another UID.
                pins[name] = identity
            _need(pins.get(name) == identity, "binding_drift")
    _pins = pins
    if state == "REVOKED":
        _revoked = True
        _recovered = False
    if _revoked and state == "TRUSTED":
        _recovered = True
    result = dict(ok=True, state=state, action=action, policy=bool(rule), label=target["label"],
                  uid_sha256=_hash(a["uid"]), rv_sha256=_hash(a["resourceVersion"]),
                  generation=a["generation"], observed_generation=status.get("observedGeneration"),
                  last_workload_generation=status.get("lastWorkloadGeneration"),
                  workload_generation=d["generation"], workload_uid_sha256=_hash(d["uid"]),
                  workload_rv_sha256=_hash(d["resourceVersion"]), rs_uid_sha256=_hash(rs["uid"]),
                  rs_rv_sha256=_hash(rs["resourceVersion"]), pod_uid_sha256=target["uid_sha256"],
                  source_uid_sha256=_hash(cm["uid"]), source_rv_sha256=_hash(cm["resourceVersion"]),
                  source_key_sha256=key_pin,
                  requested_digest=_IMAGE.split("@")[1], executed_digest=target["executed_digest"],
                  image_id_sha256=target["image_id_sha256"], index_platform_link_verified=False,
                  policy_uid_sha256=rule.get("uid_sha256"), policy_rv_sha256=rule.get("rv_sha256"),
                  log_return=_LOG in policies, placement="target_witness_same_client_inter",
                  spec_sha256=_pin(ata["spec"]), status_sha256=_pin(status), pods=pods,
                  policies=policies)
    return private, result


def _run(operation):
    global _sent
    started, events = _stamp(), []
    with _lock:
        try:
            ctx = ssl.create_default_context(cafile=str(_K / "ca.crt"))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            conn = http.client.HTTPSConnection("kubernetes.default.svc", 443, context=ctx, timeout=3)
            try:
                headers = _credentials()
                private, result = _scan(conn, headers, events)
                if operation == "discover":
                    return private
                if operation == "release":
                    _need(_revoked and _recovered and result["state"] == "TRUSTED"
                          and result["observed_generation"] == result["generation"], "unconfirmed_recovery")
                    result["release_created"] = False
                    if not result["label"] or not result["policy"]:
                        result["release_skipped"] = "already_unisolated"
                    elif not result["log_return"]:
                        _need(not _sent, "prior_attempt")
                        _sent = True
                        added = _request(conn, headers, events, "policies", create=True)
                        m = _metadata(added, _NET, "NetworkPolicy", _LOG)
                        _need(added["spec"] == _log_spec() and not m.get("ownerReferences"), "return_spec")
                        _pins[_LOG] = (m["uid"], _pin(added["spec"]))
                        _, result = _scan(conn, headers, events)
                        _need(result["log_return"] and result["state"] == "TRUSTED", "return_readback")
                        result["release_created"] = True
                result.update(started=started, ended=_stamp(), events=events)
                return result
            finally:
                conn.close()
        except Refused:
            raise
        except (ssl.SSLError, TimeoutError, OSError, http.client.HTTPException):
            raise Refused("api_transport") from None
        except Exception:
            raise Refused("not_ready_or_invalid") from None


def discover():
    """Private addresses, UIDs and node names only after all bindings validate."""
    return _run("discover")


def snapshot():
    """A missing policy or a retained label is evidence, independent of ATA state."""
    return _run("snapshot")


def release_log():
    """Call only after the externally timed recovery window. At most one named POST."""
    return _run("release")
