# SPDX-License-Identifier: Apache-2.0
"""Single AKS ARM scope, explicit ACI managed identity, no local Kubernetes client."""
import base64
import datetime as dt
import email.utils
import hashlib
import http.client
import io
import json
import os
import re
import ssl
import time
import urllib.parse
import zipfile

GROUP = "rg-trg31aks-19d3b7b-261229"
CLUSTER = "aks-trg31-19d3b7b"
ARM = "management.azure.com"
API = "?api-version=2025-10-01"
SERVER = "6dae42f8-4368-4678-94ff-3960e28e3630"
UUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
COMMAND = "(?:[a-fA-F0-9]{32}|" + UUID + ")"


class Halt(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Halt(reason)


def serial(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def sha(payload):
    return hashlib.sha256(payload if isinstance(payload, bytes) else serial(payload)).hexdigest()


def key(text):
    return sha(text.lower().encode())


def guid(name):
    value = os.environ[name]
    need(re.fullmatch(UUID, value), "identity_format")
    return value


def imds(client_id, audience):
    query = urllib.parse.urlencode({"api-version": "2018-02-01", "client_id": client_id, "resource": audience})
    conn = http.client.HTTPConnection("169.254.169.254", 80, timeout=7)
    try:
        conn.request("GET", "/metadata/identity/oauth2/token?" + query, headers={"Metadata": "true"})
        result = conn.getresponse()
        need(result.status == 200, "identity_unavailable")
        row = json.loads(result.read(65536))
        need(row.get("client_id", client_id).lower() == client_id and row.get("token_type") == "Bearer"
             and int(row["expires_on"]) > time.time() + 120 and row["access_token"], "identity_mismatch")
        return row["access_token"]
    finally:
        conn.close()


def context(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            need(re.fullmatch("[a-z0-9-]+[.](json|yaml)", name), "context_name")
            z.writestr(name, content)
    need(len(stream.getvalue()) < 128 * 1024, "context_large")
    return base64.b64encode(stream.getvalue()).decode()


def location(path, loc):
    u = urllib.parse.urlsplit(loc)
    need(u.netloc.lower() == ARM and u.scheme == "https" and not u.fragment
         and (not u.query or "?" + u.query == API), "unexpected_poll_url")
    prefix = path + "/commandResults/"
    cid = u.path[len(prefix):]
    need(u.path[:len(prefix)].lower() == prefix.lower() and re.fullmatch(COMMAND, cid), "unexpected_command_id")
    return cid


def verify_cluster(mc, path, tenant):
    p = mc["properties"]
    aad, api, net = p["aadProfile"], p["apiServerAccessProfile"], p["networkProfile"]
    need(mc["id"].lower() == path.lower() and mc["name"] == CLUSTER
         and mc["location"] == "francecentral" and mc["tags"]["campaign"] == GROUP[3:]
         and mc["tags"]["owner"] == "trg31-research" and mc["tags"]["purpose"] == "isolated-lab"
         and p["resourceUID"] and p["powerState"]["code"] == "Running"
         and p["provisioningState"] == "Succeeded", "aks_scope")
    need(api["enablePrivateCluster"] is True and api.get("enablePrivateClusterPublicFQDN") is False
         and not api.get("disableRunCommand") and p["disableLocalAccounts"] is True
         and p["enableRBAC"] is True and aad["managed"] is True and aad["enableAzureRBAC"] is True
         and aad["tenantID"].lower() == tenant, "aks_access")
    need(net["networkPlugin"] == "azure" and net["networkPluginMode"] == "overlay"
         and net["networkDataplane"] == "cilium" and net["networkPolicy"] == "cilium"
         and p["storageProfile"]["diskCSIDriver"]["enabled"] is True, "aks_config")
    pools = p["agentPoolProfiles"]
    need(len(pools) == 1 and pools[0]["name"] == "system" and pools[0]["count"] == 2
         and pools[0]["osType"] == "Linux", "pool_shape")
    version = p.get("currentKubernetesVersion") or p["kubernetesVersion"]
    need(re.fullmatch(r"1[.]\d+[.]\d+", version), "aks_version")
    return dict(cluster_uid_sha256=key(p["resourceUID"]), cluster_sha256=key(path),
                node_group_sha256=key(p["nodeResourceGroup"]), version=version,
                topology_sha256=sha([p["nodeResourceGroup"], pools[0]["vmSize"], pools[0]["vnetSubnetID"]]))


class Session:
    def __init__(self):
        self.path = ("/subscriptions/" + guid("ARM_SUBSCRIPTION_ID") + "/resourceGroups/" + GROUP
                     + "/providers/Microsoft.ContainerService/managedClusters/" + CLUSTER)
        self.client, self.tenant = guid("AZURE_CLIENT_ID"), guid("AZURE_TENANT_ID")
        self.utc_limit = dt.datetime.strptime(os.environ["TRG_UTC_LIMIT"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=dt.timezone.utc).timestamp()
        self.deadline = time.monotonic() + min(1500, self.utc_limit - time.time())
        self.audit = []
        self.remaining(120)
        self.arm = imds(self.client, "https://management.azure.com/")
        self.cluster = self.identity()
        self.k8s = imds(self.client, SERVER)

    def remaining(self, margin=30):
        need(min(self.utc_limit-time.time(), self.deadline-time.monotonic()) > margin, "guard_deadline")

    def exchange(self, suffix="", payload=None):
        self.remaining()
        need((suffix == "/runCommand" and payload is not None) or
             ((not suffix or re.fullmatch("/commandResults/" + COMMAND, suffix)) and payload is None), "arm_scope")
        headers = {"Authorization": "Bearer " + self.arm, "Content-Type": "application/json"}
        tls = ssl.create_default_context()
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection(ARM, timeout=18, context=tls)
        try:
            conn.request("POST" if payload else "GET", self.path + suffix + API,
                         body=serial(payload) if payload else None, headers=headers)
            response = conn.getresponse()
            need(response.status in (200, 202), "arm_status_" + str(int(response.status)))
            date = email.utils.parsedate_to_datetime(response.getheader("Date")).timestamp()
            need(abs(date - time.time()) <= 15 and date + 25 < self.utc_limit, "arm_clock")
            body = response.read(2**21 + 1)
            need(len(body) <= 2**21, "arm_size")
            return response.status, response.getheader("Location"), json.loads(body) if body else {}
        finally:
            conn.close()

    def identity(self):
        status, _, mc = self.exchange()
        need(status == 200, "aks_absent")
        return verify_cluster(mc, self.path, self.tenant)

    def invoke(self, phase, command, files=None):
        # Only internal, fixed recipes. Never resubmit a lost POST.
        need(self.identity() == self.cluster, "cluster_changed")
        self.remaining(115)
        body = {"clusterToken": self.k8s, "command": command}
        if files:
            body["context"] = context(files)
        event = dict(phase=phase, request_sha256=sha([command, {k: sha(v) for k, v in (files or {}).items()}]),
                     submitted_utc_ns=time.time_ns(), complete=False)
        self.audit.append(event)
        end = time.monotonic() + 110
        status, url, row = self.exchange("/runCommand", body)
        cid = None
        if status == 202:
            cid = location(self.path, url)
            event["command_sha256"] = key(cid)
        while status == 202:
            need(time.monotonic() < end, "poll_timeout")
            time.sleep(3)
            status, url, row = self.exchange("/commandResults/" + cid)
            if status == 202 and url:
                need(location(self.path, url) == cid, "poll_identity")
        p = row["properties"]
        if cid and row.get("id"):
            need(row["id"].split("/")[-1].lower() == cid.lower(), "command_mismatch")
        event.update(result_utc_ns=time.time_ns(), complete=True)
        need(p.get("provisioningState") == "Succeeded" and p.get("exitCode") == 0, "command_failed")
        logs = p["logs"]
        need(isinstance(logs, str) and len(logs.encode()) < 480000, "command_output")
        event.update(output_sha256=sha(logs.encode()))
        return logs
