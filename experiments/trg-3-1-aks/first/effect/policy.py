# SPDX-License-Identifier: Apache-2.0
"""Single-use, in-cluster observation of the existing q1-fence. No TRG calls."""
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

_NS = "trg-q1"
_SA = "q1-collector"
_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
_POLICY = "/apis/networking.k8s.io/v1/namespaces/trg-q1/networkpolicies/q1-fence"
_ROLES = ("target", "witness", "client")
_PODS = {r: "/api/v1/namespaces/trg-q1/pods/q1-" + r for r in _ROLES}
_LIMIT = 2 * 1024**2


def _clock():
    lo = time.monotonic_ns()
    wall = time.time_ns()
    return dict(lo_ns=lo, utc_ns=wall, hi_ns=time.monotonic_ns())


def _digest(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class _Refused(Exception):
    pass


def _need(test, code):
    if not test:
        raise _Refused(code)


def _unique(items):
    result = dict(items)
    _need(len(items) == len(result), "ambiguous_json")
    return result


def _meta(obj, kind, name):
    v = "v1" if kind == "Pod" else "networking.k8s.io/v1"
    m = obj["metadata"]
    _need(obj["kind"] == kind and obj["apiVersion"] == v and m["name"] == name
          and m["namespace"] == _NS and m.get("deletionTimestamp") is None, "object_mismatch")
    uid, rv = m["uid"], m["resourceVersion"]
    _need(isinstance(uid, str) and uid and isinstance(rv, str) and rv, "missing_identity")
    return m, uid, rv


class Fence:
    """One instance per trial. Never serialize the object or its private bindings."""

    def __init__(self, token_path=_DIR / "token", ca_path=_DIR / "ca.crt"):
        self._token_path, self._ca_path = Path(token_path), Path(ca_path)
        self._lock = threading.Lock()
        self._reference = self._uid = self._rv = None
        self._expected = "disabled"
        self._attempted = self._owned = self._closed = self._halted = False
        self.bindings = {}

    def _credential(self):
        token = self._token_path.read_text(encoding="ascii").strip()
        _need(len(token) < 32768 and re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token), "token_format")
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)),
                            object_pairs_hook=_unique)
        # Local mix-up check only. The API server authenticates the bearer token.
        _need(claims.get("sub") == "system:serviceaccount:" + _NS + ":" + _SA, "wrong_subject")
        return token

    def _request(self, role, patch=None):
        path = _POLICY if role == "fence" else _PODS[role]
        _need(patch is None or role == "fence", "forbidden_path")
        verb = "GET" if patch is None else "PATCH"
        ctx = ssl.create_default_context(cafile=str(self._ca_path))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection("kubernetes.default.svc", 443, context=ctx, timeout=3)
        headers = {"Accept": "application/json", "Authorization": "Bearer " + self._credential()}
        data = None
        if patch is not None:
            data = json.dumps(patch, separators=(",", ":"), allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json-patch+json"
        event = dict(verb=verb, resource="q1-" + role, status=None, before=_clock())
        self._events.append(event)
        try:
            conn.request(verb, path, body=data, headers=headers)
            res = conn.getresponse()
            event["status"] = res.status
            event["headers"] = _clock()
            _need(res.status == 200, "http_" + str(res.status))
            raw = res.read(_LIMIT + 1)
            _need(len(raw) <= _LIMIT, "response_too_large")
        finally:
            event["after"] = _clock()
            conn.close()
        obj = json.loads(raw, object_pairs_hook=_unique)
        meta, uid, rv = _meta(obj, "NetworkPolicy" if role == "fence" else "Pod", "q1-" + role)
        event.update(uid_sha256=_digest(uid), rv_sha256=_digest(rv))
        return obj, meta, uid, rv

    def _pods(self):
        pods = {}
        for role in _ROLES:
            obj, meta, uid, _ = self._request(role)
            spec, status = obj["spec"], obj["status"]
            _need(meta["labels"].get("trg-role") == role, "pod_selector")
            _need(status["phase"] == "Running" and spec.get("hostNetwork", False) is False,
                  "pod_state")
            node = spec.get("nodeName")
            _need(isinstance(node, str) and node and isinstance(status.get("podIP"), str), "pod_binding")
            ip = ipaddress.ip_address(status["podIP"])
            _need(not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local),
                  "pod_address")
            pods[role] = (uid, str(ip), node)
            self._events[-1].update(role=role, phase="Running",
                                    ready=any(x.get("type") == "Ready" and x.get("status") == "True"
                                              for x in status.get("conditions", [])))
        _need(all(len({p[k] for p in pods.values()}) == 3 for k in (0, 1)), "pod_collision")
        _need(pods["target"][2] == pods["witness"][2] != pods["client"][2], "placement")
        _need(self._reference is None or pods == self._reference, "pod_drift")
        self._reference = pods
        self._placement = "target_witness_same_client_inter"

    def _policy(self, mode, patch=None):
        obj, _, uid, rv = self._request("fence", patch)
        spec = obj["spec"]
        _need(set(spec) <= {"podSelector", "policyTypes", "ingress"} and
              spec["policyTypes"] == ["Ingress"] and spec.get("ingress", []) == [] and
              spec["podSelector"] == {"matchLabels": {"trg-role": mode}}, "policy_shape")
        _need(self._uid is None or self._uid == uid, "policy_uid_drift")
        _need(self._rv is None or ((self._rv != rv) if patch is not None else (self._rv == rv)),
              "policy_rv_drift")
        self._events[-1]["mode"] = mode
        self._uid, self._rv = uid, rv
        return spec

    def _change(self, spec, mode):
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": self._uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": self._rv},
            {"op": "test", "path": "/spec", "value": spec},
            {"op": "replace", "path": "/spec/podSelector/matchLabels/trg-role", "value": mode},
        ]
        self._policy(mode, patch)
        self._expected = mode
        self._owned = mode == "target"
        self._policy(mode)
        self._pods()

    def _perform(self, operation):
        with self._lock:
            started = _clock()
            self._events, self._placement, self.bindings = [], None, {}
            reason = "ok"
            try:
                if operation == "block":
                    _need(not self._halted and not self._attempted and self._uid is not None
                          and self._expected == "disabled", "block_not_armed")
                    self._attempted = True
                if operation == "restore":
                    _need(self._owned and not self._closed and self._expected == "target",
                          "restore_not_owned")
                    self._closed = True
                self._pods()
                spec = self._policy(self._expected)
                if operation != "read":
                    self._change(spec, "target" if operation == "block" else "disabled")
                self.bindings = {role: dict(uid=p[0], ip=p[1]) for role, p in self._reference.items()}
            except _Refused as exc:
                reason = str(exc)
            except ssl.SSLError:
                reason = "tls"
            except TimeoutError:
                reason = "timeout"
            except (OSError, http.client.HTTPException):
                reason = "transport_or_projection"
            except Exception:
                reason = "invalid_input"
            if reason != "ok":
                self._halted = True
            return dict(operation=operation, ok=reason == "ok", reason=reason,
                        mode=self._expected if reason == "ok" else "unknown",
                        started=started, ended=_clock(), events=self._events,
                        placement=self._placement, restore_eligible=self._owned and not self._closed)

    def read(self):
        return self._perform("read")

    def block(self):
        return self._perform("block")

    def restore(self):
        return self._perform("restore")
