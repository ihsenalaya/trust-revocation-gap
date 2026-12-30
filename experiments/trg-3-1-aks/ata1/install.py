# SPDX-License-Identifier: Apache-2.0
"""One-shot private AKS bootstrap. Only ATA CRD creation and one local receipt."""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import ssl
import sys
import time
from urllib.parse import urlencode

YAML_SHA = "47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe"
AKS = "6dae42f8-4368-4678-94ff-3960e28e3630"
NS, SA, NOTE = "trg-q1", "ata1-installer", "ata1-note"
DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
GROUP, VERSION = "trust.trustgap.io", "v1alpha1"
NAMES = dict(kind="ArtifactTrustAssessment", listKind="ArtifactTrustAssessmentList",
             plural="artifacttrustassessments", singular="artifacttrustassessment")
NAME = NAMES["plural"] + "." + GROUP
BASE = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
ITEM = BASE + "/" + NAME
CM = "/api/v1/namespaces/" + NS + "/configmaps/" + NOTE
DRY = BASE + "?dryRun=All&fieldValidation=Strict"
CREATE = BASE + "?fieldValidation=Strict"
GUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
MAX = 1024 * 1024
mono = time.monotonic_ns
S = 10**9


def stamp():
    return [mono(), time.time_ns(), mono()]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pack(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class Stop(Exception):
    pass


def need(ok, word):
    if not ok:
        raise Stop(word)


def unique(items):
    obj = dict(items)
    need(len(obj) == len(items), "duplicate_key")
    return obj


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique)


def token(path, federated=False):
    jwt = path.read_text("ascii").strip()
    need(len(jwt) < 32768 and re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", jwt), "projection")
    part = jwt.split(".")[1]
    claims = parse(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    # These are mix-up checks only. The two servers authenticate the tokens.
    need(claims["sub"] == "system:serviceaccount:" + NS + ":" + SA, "subject")
    if federated:
        need(claims["aud"] in ("api://AzureADTokenExchange", ["api://AzureADTokenExchange"]),
             "assertion_audience")
    return jwt


def request(host, ctx, verb, path, body=None, bearer=None):
    headers = {"Accept": "application/json", "Connection": "close"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    if body is not None:
        headers["Content-Type"] = "application/json" if bearer else "application/x-www-form-urlencoded"
    conn = http.client.HTTPSConnection(host, 443, timeout=6, context=ctx)
    try:
        conn.request(verb, path, body=body, headers=headers)
        res = conn.getresponse()
        raw = res.read(MAX + 1)
        need(len(raw) <= MAX, "oversize")
        if res.getheader("Content-Length") is not None:
            need(int(res.getheader("Content-Length")) == len(raw), "truncated")
        return res.status, raw
    finally:
        conn.close()


def exchange():
    tenant = os.environ["AZURE_TENANT_ID"].lower()
    client = os.environ["TRG_INSTALL_CLIENT_ID"].lower()
    need(re.fullmatch(GUID, tenant) and re.fullmatch(GUID, client) and client != tenant, "identity")
    form = urlencode(dict(client_id=client, grant_type="client_credentials", scope=AKS + "/.default",
        client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion=token(Path("/var/run/trg/token"), True))).encode("ascii")
    code, raw = request("login.microsoftonline.com", ssl.create_default_context(), "POST",
                        "/" + tenant + "/oauth2/v2.0/token", form)
    if code != 200:
        return code, None
    data = parse(raw)
    access = data["access_token"]
    need(data["token_type"].lower() == "bearer" and int(data["expires_in"]) > 225 and
         isinstance(access, str) and 0 < len(access) < 65536 and
         re.fullmatch(r"[a-zA-Z0-9_.~-]+", access), "invalid_token")
    return code, access


def manifest(raw):
    expected = os.environ["TRG_SPEC_SHA"]
    need(0 < len(raw) < MAX and re.fullmatch("[0-9a-f]{64}", expected)
         and sha(raw) == expected, "file_pin")
    doc = parse(raw)
    need(set(doc) == {"apiVersion", "kind", "metadata", "spec"} and
         doc["apiVersion"] == "apiextensions.k8s.io/v1" and doc["kind"] == "CustomResourceDefinition"
         and doc["metadata"] == {"name": NAME, "annotations": {
             "controller-gen.kubebuilder.io/version": "v0.16.5"}}, "definition")
    spec = doc["spec"]
    need(set(spec) == {"group", "scope", "names", "versions"} and spec["group"] == GROUP and
         spec["scope"] == "Namespaced" and spec["names"] == NAMES and len(spec["versions"]) == 1,
         "scope")
    v = spec["versions"][0]
    need(set(v) == {"name", "served", "storage", "schema", "subresources", "additionalPrinterColumns"}
         and v["name"] == VERSION and v["served"] is True and v["storage"] is True
         and v["subresources"] == {"status": {}}, "version")
    root = v["schema"]["openAPIV3Schema"]
    props = root["properties"]
    need(root["type"] == "object" and set(props) == {"apiVersion", "kind", "metadata", "spec", "status"},
         "root_fields")
    fields = props["spec"]["properties"]
    need(set(fields) == {"artifactRef", "criticality", "enforcementPolicy", "schedulingStrategy",
                        "sources", "stalenessBudget", "workload"} and
         set(props["spec"]["required"]) == set(fields) - {"schedulingStrategy"} and
         fields["artifactRef"]["pattern"] == r"^.+@sha256:[a-f0-9]{64}$" and
         fields["sources"]["minItems"] == 1 and
         "ControlledEvidence" in fields["sources"]["items"]["properties"]["type"]["enum"], "spec_fields")
    need(set(props["status"]["properties"]) == {"conditions", "currentEnforcementAction", "lastTransition",
         "lastWorkloadGeneration", "observedGeneration", "sourceStates", "trustState"}, "status_fields")
    return spec


def compare(doc, expected):
    m = doc["metadata"]
    need(doc["apiVersion"] == "apiextensions.k8s.io/v1" and doc["kind"] == "CustomResourceDefinition"
         and m["name"] == NAME and not m.get("namespace") and not m.get("deletionTimestamp")
         and not m.get("ownerReferences"), "returned_identity")
    actual = dict(doc["spec"])
    # The only tolerated defaulted spec fields. Keep the entire schema, including allOf.
    need(actual.pop("conversion", {"strategy": "None"}) == {"strategy": "None"}
         and actual.pop("preserveUnknownFields", False) is False, "conversion")
    need(pack(actual) == pack(expected), "spec_drift")
    return m


class Session:
    def __init__(self):
        now = stamp()
        self.start = now[0]
        self.out = dict(ok=False, phase="projection", code=0, uid_sha256=None,
                        created=False, dry_run=False, established=False, names_accepted=False,
                        started=now, yaml_sha256=YAML_SHA, events=[])
        self.access = None
        self.note = None

    def init(self):
        need((DIR / "namespace").read_text().strip() == NS, "namespace")
        ip = ipaddress.ip_address(os.environ["KUBERNETES_SERVICE_HOST"])
        need(ip.is_private and not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local)
             and os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS", "443") == "443", "private_api")
        self.host = str(ip)
        self.ca = ssl.create_default_context(cafile=str(DIR / "ca.crt"))
        self.ca.minimum_version = ssl.TLSVersion.TLSv1_2
        code, raw = self.local()
        need(code == 200, "note_get")
        cm = parse(raw)
        m = cm["metadata"]
        need(cm["kind"] == "ConfigMap" and cm["apiVersion"] == "v1" and m["namespace"] == NS
             and m["name"] == NOTE and m["uid"] and m["resourceVersion"] and not m.get("deletionTimestamp")
             and not cm.get("immutable") and "receipt" not in cm.get("data", {})
             and "receipt" not in cm.get("binaryData", {}), "note_occupied")
        self.note = cm

    def local(self, body=None):
        # The native SA has GET / UPDATE of this one named ConfigMap only.
        return request(self.host, self.ca, "GET" if body is None else "PUT", CM, body, token(DIR / "token"))

    def api(self, phase, path, body=None):
        # No discovery, no list and no update, patch or delete on any definition.
        need((path == ITEM and body is None) or (path in (DRY, CREATE) and body is not None), "path")
        self.out.update(phase=phase, code=0)
        verb = "GET" if body is None else "POST"
        event = dict(phase=phase, before=stamp(), code=0)
        self.out["events"].append(event)
        try:
            code, raw = request(self.host, self.ca, verb, path, body, self.access)
            event["code"] = self.out["code"] = code
        finally:
            event["after"] = stamp()
        return code, raw

    def probe(self, phase, path, body=None):
        # Only non-mutating probes can wait for an explicit RBAC propagation denial.
        while True:
            code, raw = self.api(phase, path, body)
            if code != 403:
                return code, parse(raw)
            need(mono() + 5*S < self.start + 150*S, "denied")
            time.sleep(5)

    def install(self):
        self.out["phase"] = "input"
        raw = Path("/code/ata.json").read_bytes()
        expected = manifest(raw)
        self.out.update(json_sha256=sha(raw), spec_sha256=sha(pack(expected)))
        self.out["phase"] = "federation"
        code, self.access = exchange()
        self.out["code"] = code
        need(code == 200 and self.access, "exchange_failed")
        code, prior = self.probe("lookup", ITEM)
        if code == 200:
            compare(prior, expected)
            self.out["uid_sha256"] = sha(prior["metadata"]["uid"].encode())
            raise Stop("already_present")
        need(code == 404 and prior["kind"] == "Status" and prior["reason"] == "NotFound" and
             prior["details"]["name"] == NAME and prior["details"]["group"] == "apiextensions.k8s.io",
             "absence_unproven")
        code, trial = self.probe("dry_run", DRY, raw)
        need(code == 201, "dry_run_refused")
        compare(trial, expected)
        self.out["dry_run"] = True
        # A concurrent create yields a conflict. Never replace, never replay a lost response.
        code, raw_response = self.api("create", CREATE, raw)
        need(code == 201, "create_refused")
        self.out["created"] = True
        meta = compare(parse(raw_response), expected)
        uid = meta["uid"]
        need(uid and meta["resourceVersion"], "creation_identity")
        self.out["uid_sha256"] = sha(uid.encode())
        for _ in range(26):
            code, current = self.probe("confirm", ITEM)
            need(code == 200, "confirm_refused")
            meta = compare(current, expected)
            need(meta["uid"] == uid and meta["resourceVersion"], "replacement")
            status = current.get("status") or {}
            conditions = status.get("conditions") or []
            states = {c["type"]: c["status"] for c in conditions}
            need(len(states) == len(conditions) and states.get("NamesAccepted") != "False"
                 and not any(states.get(k) == "True" for k in ("Terminating", "NonStructuralSchema")),
                 "condition_refused")
            self.out["names_accepted"] = states.get("NamesAccepted") == "True"
            self.out["established"] = states.get("Established") == "True"
            if self.out["established"] and self.out["names_accepted"]:
                accepted = dict(status["acceptedNames"])
                for key in ("shortNames", "categories"):
                    if accepted.get(key) in (None, []):
                        accepted.pop(key, None)
                need(accepted == NAMES and status["storedVersions"] == [VERSION], "stored_schema")
                self.out.update(ok=True, phase="established", rv_sha256=sha(meta["resourceVersion"].encode()))
                return
            time.sleep(1)
        raise Stop("not_established")

    def seal(self):
        # Keep the original UID and resourceVersion so any concurrent change conflicts.
        self.out["ended"] = stamp()
        self.out["elapsed_ms"] = (self.out["ended"][2] - self.start) // 1_000_000
        receipt = pack(self.out).decode("ascii")
        need(len(receipt) <= 32768, "receipt_limit")
        self.note.setdefault("data", {})["receipt"] = receipt
        code, raw = self.local(pack(self.note))
        need(code == 200, "note_write")
        doc = parse(raw)
        need(doc["metadata"]["uid"] == self.note["metadata"]["uid"]
             and doc["data"]["receipt"] == receipt, "note_changed")
        code, raw = self.local()
        need(code == 200, "note_readback")
        doc = parse(raw)
        need(doc["metadata"]["uid"] == self.note["metadata"]["uid"]
             and doc["data"]["receipt"] == receipt, "note_readback")


def timeout(*_):
    raise Stop("deadline")


def main():
    session = Session()
    signal.signal(signal.SIGALRM, timeout)
    signal.setitimer(signal.ITIMER_REAL, 202)
    try:
        session.init()
        session.install()
    except Exception as exc:
        session.out.update(ok=False, reason=str(exc) if isinstance(exc, Stop) else "transport_or_input")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if session.note is None:
        print(pack(session.out).decode("ascii"), flush=True)
        return 2
    try:
        signal.setitimer(signal.ITIMER_REAL, max(.01, 224 - (mono() - session.start)/S))
        session.seal()
    except Exception:
        print('{"ok":false,"phase":"receipt","code":0}', flush=True)
        return 2
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    print(pack(session.out).decode("ascii"), flush=True)
    return 0 if session.out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
