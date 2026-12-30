# SPDX-License-Identifier: Apache-2.0
"""Single ACI check. One private, authenticated namespace GET and no cluster command."""
import base64
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import time
import urllib.parse

SERVER = "6dae42f8-4368-4678-94ff-3960e28e3630"
ZONE = ".privatelink.francecentral.azmk8s.io"
NODES = ipaddress.ip_network("10.182.0.0/24")
GUID = r"[0-9a-f]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
ROUTE = "/api/v1/namespaces/kube-system"


class Refused(Exception):
    pass


def need(ok):
    if not ok:
        raise Refused("unverified")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(text):
    need(type(text) is str and re.fullmatch(r"[a-f0-9]{64}", text) and text != "0"*64)
    return text


def unique(items):
    d = dict(items)
    need(len(d) == len(items))
    return d


def decode(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=lambda _: need(False))
    need(type(obj) is dict)
    return obj


def epoch(text):
    need(type(text) is str and len(text) == 20)
    n = dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    need(n.strftime("%Y-%m-%dT%H:%M:%SZ") == text)
    return int(n.timestamp())


def endpoint(name, address):
    need(name.endswith(ZONE) and len(name) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")))
    ip = ipaddress.ip_address(address)
    need(ip in NODES and NODES[4] <= ip < NODES.broadcast_address)


def pem(encoded, fingerprint):
    raw = base64.b64decode(encoded, validate=True)
    need(len(raw) <= 16384 and sha(raw) == digest(fingerprint))
    text = raw.decode("ascii")
    need(re.fullmatch(r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----(?:\r?\n)?", text))
    return text


def resolve(name, address):
    endpoint(name, address)
    answers = socket.getaddrinfo(name+".", 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    need(answers and all(f == socket.AF_INET and addr[0] == address for f, _, _, _, addr in answers))


def get(conn, path, headers):
    try:
        conn.request("GET", path, headers=headers)
        result = conn.getresponse()
        need(result.status == 200 and result.getheader("Content-Type", "").lower().split(";")[0] == "application/json")
        raw = result.read(131073)
        need(len(raw) <= 131072 and int(result.getheader("Content-Length", len(raw))) == len(raw))
        return decode(raw)
    finally:
        conn.close()


def identity(client):
    need(re.fullmatch(GUID, client) and client.strip("0-"))
    params = urllib.parse.urlencode({"api-version": "2018-02-01", "client_id": client, "resource": SERVER})
    reply = get(http.client.HTTPConnection("169.254.169.254", 80, timeout=5),
                "/metadata/identity/oauth2/token?"+params, {"Metadata": "true"})
    need(reply.get("client_id", client).lower() == client and reply["token_type"].lower() == "bearer"
         and int(reply["expires_on"]) >= time.time()+30
         and re.fullmatch(r"[a-zA-Z0-9._-]{64,65536}", reply["access_token"]))
    return reply["access_token"]


class Pinned(http.client.HTTPSConnection):
    """SNI and Host use the AKS name. TCP connects only to its reviewed /32."""
    def __init__(self, name, address, certificate):
        endpoint(name, address)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cadata=certificate)
        super().__init__(name, 443, timeout=8, context=context)
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, 443), timeout=8)
        try:
            need(sock.getpeername()[:2] == (self.address, 443))
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


def inspect_namespace(reply):
    need(reply["kind"] == "Namespace" and reply["apiVersion"] == "v1"
         and reply["metadata"]["name"] == "kube-system" and not reply["metadata"].get("deletionTimestamp")
         and reply["status"]["phase"] == "Active")
    uid = reply["metadata"]["uid"]
    need(re.fullmatch(GUID, uid) and uid.strip("0-"))
    return sha(uid.encode("ascii"))


def probe(env):
    begin = time.time_ns()
    name, address = env["TRG_PRIVATE_FQDN"], env["TRG_PRIVATE_ADDRESS"]
    end = epoch(env["TRG_EXPIRES"])
    need(time.time() < end <= time.time()+900)
    review = digest(env["TRG_REVIEW_SHA256"])
    cluster = digest(env["TRG_UID_SHA256"])
    certificate = pem(env["TRG_CA_PEM_B64"], env["TRG_CA_SHA256"])
    resolve(name, address)
    client = Pinned(name, address, certificate)
    token = identity(env["AZURE_CLIENT_ID"])
    need(time.time() < end)
    found = get(client, ROUTE, {"Authorization": "Bearer "+token, "Accept": "application/json"})
    system = inspect_namespace(found)
    finish = time.time_ns()
    need(begin <= finish < end*10**9)
    return dict(schema="trg.aks.path-check/1", scope="one-namespace-get", passed=True,
                approved_cluster_uid_sha256=cluster, observed_system_uid_sha256=system,
                review_sha256=review, started_ns=begin, ended_ns=finish)


def timeout(*_):
    raise Refused("timeout")


def main():
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(30)
    try:
        result = probe(os.environ)
    except Exception:
        result = dict(schema="trg.aks.path-check/1", scope="one-namespace-get", passed=False)
    finally:
        signal.alarm(0)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
