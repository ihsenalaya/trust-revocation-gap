# SPDX-License-Identifier: Apache-2.0
"""Read q1-target just before issuing evidence. No registry or other API calls."""
import base64
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import time

_SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
_DIGEST = r"sha256:[0-9a-f]{64}"


def _sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _clock():
    lo = time.monotonic_ns()
    wall = time.time_ns()
    return dict(lo_ns=lo, utc_ns=wall, hi_ns=time.monotonic_ns())


def verify(uid, image):
    """Only ok=True confirms the Pod binding. image is the full pinned reference."""
    out = dict(ok=False, reason="expected_binding", started=_clock())
    try:
        if not (isinstance(uid, str) and uid and isinstance(image, str) and
                re.fullmatch(r"[^\s@]+@" + _DIGEST, image)):
            return out
        out.update(uid_sha256=_sha(uid), image_sha256=_sha(image),
                   requested_digest=image.rsplit("@", 1)[1])
        out["reason"] = "projection"
        token = (_SA / "token").read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token):
            return out
        part = token.split(".")[1]
        sub = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["sub"]
        if sub != "system:serviceaccount:trg-q1:q1-collector":
            return out
        context = ssl.create_default_context(cafile=str(_SA / "ca.crt"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection("kubernetes.default.svc", 443, context=context, timeout=3)
        out["reason"] = "transport"
        try:
            out["before"] = _clock()
            conn.request("GET", "/api/v1/namespaces/trg-q1/pods/q1-target",
                         headers={"Accept": "application/json", "Authorization": "Bearer " + token})
            res = conn.getresponse()
            out["status"] = res.status
            if res.status != 200:
                out["reason"] = "api_refused"
                return out
            raw = res.read(2097153)
        finally:
            out["after"] = _clock()
            conn.close()
        out["reason"] = "pod_identity"
        if len(raw) > 2097152:
            return out
        pod = json.loads(raw)
        meta, state = pod["metadata"], pod["status"]
        if not (pod["apiVersion"] == "v1" and pod["kind"] == "Pod" and
                meta["namespace"] == "trg-q1" and meta["name"] == "q1-target" and
                meta["uid"] == uid and meta.get("deletionTimestamp") is None):
            return out
        out["rv_sha256"] = _sha(meta["resourceVersion"])
        out["reason"] = "not_ready"
        if state["phase"] != "Running" or [c["status"] for c in state["conditions"]
                                           if c["type"] == "Ready"] != ["True"]:
            return out
        out["reason"] = "container_binding"
        app, = pod["spec"]["containers"]
        live, = state["containerStatuses"]
        if not (app["name"] == live["name"] == "measure" and app["image"] == image and
                live["ready"] is True and isinstance(live["state"].get("running"), dict)):
            return out
        out["reason"] = "image_id"
        image_id = live["imageID"]
        pin = re.fullmatch(r"(?:(?:docker-pullable|docker|containerd|cri-o)://)?(?:[^\s@]+@)?("
                           + _DIGEST + r")", image_id)
        if not pin:
            return out
        out.update(ok=True, reason="ok", image_id_sha256=_sha(image_id),
                   executed_digest=pin.group(1), same_digest_text=pin.group(1) == out["requested_digest"],
                   index_platform_link_verified=False)
        return out
    except Exception:
        return out
    finally:
        out["ended"] = _clock()
