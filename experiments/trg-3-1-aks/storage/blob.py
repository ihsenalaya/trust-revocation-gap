# SPDX-License-Identifier: Apache-2.0
"""Azure public cloud. No SAS, shared keys, connection strings or ambient CLI."""
import base64
import email.utils
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import time
import urllib.parse as url

MAX = 5 << 20
RESOURCE = "https://storage.azure.com/"
API = "2023-11-03"
UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"


class Fault(Exception):
    """Only hardcoded, publishable codes may be raised or logged."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(ok, code):
    if not ok:
        raise Fault(code)


def slug(value):
    check(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", value)
          and not value.endswith("."), "bad_identifier")
    return value


def sha(data):
    return hashlib.sha256(data).hexdigest()


def raw(method, host, path, body, headers, *, port=443, limit=MAX, local=False):
    """No proxies, redirects, redirects-to-IMDS or user-provided Blob endpoints."""
    if local:
        conn = http.client.HTTPConnection(host, port, timeout=5)
    else:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection(host, port, timeout=8, context=ctx)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        h = {k.lower(): v for k, v in r.getheaders()}
        chunk = r.read(limit + 1)
        check(len(chunk) <= limit, "oversize")
        if "content-length" in h and len(chunk) != int(h["content-length"]):
            raise Fault("short_read")
        return r.status, h, chunk
    except ssl.SSLCertVerificationError:
        raise Fault("invalid_tls") from None
    except (OSError, http.client.HTTPException, ValueError):
        raise Fault("transport") from None
    finally:
        conn.close()


class Identity:
    def __init__(self, mode):
        self.mode = mode
        self.client = os.environ.get("AZURE_CLIENT_ID", "")
        check(re.fullmatch(UUID, self.client), "client_id")
        check(mode in ("wi", "aci", "aca"), "identity_mode")
        self.until = 0

    def request(self):
        if self.mode == "wi":
            tenant = os.environ.get("AZURE_TENANT_ID", "")
            check(re.fullmatch(UUID, tenant), "tenant_id")
            path = Path(os.environ.get("AZURE_FEDERATED_TOKEN_FILE", ""))
            check(path.is_absolute() and path.is_file() and path.stat().st_size <= 32768, "federation_file")
            assertion = path.read_text(encoding="ascii").strip()
            check(assertion and assertion.count(".") == 2, "federation_file")
            body = url.urlencode(dict(client_id=self.client, grant_type="client_credentials",
                                      scope=RESOURCE + ".default", client_assertion=assertion,
                                      client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer"))
            return raw("POST", "login.microsoftonline.com", f"/{tenant}/oauth2/v2.0/token",
                       body.encode("ascii"), {"Content-Type": "application/x-www-form-urlencoded"}, limit=65536)
        if self.mode == "aci":
            query = url.urlencode({"api-version": "2018-02-01", "resource": RESOURCE, "client_id": self.client})
            return raw("GET", "169.254.169.254", "/metadata/identity/oauth2/token?" + query,
                       None, {"Metadata": "true"}, port=80, local=True, limit=65536)
        ep = url.urlsplit(os.environ.get("IDENTITY_ENDPOINT", ""))
        header = os.environ.get("IDENTITY_HEADER", "")
        check(ep.scheme == "http" and ep.hostname and ep.path and not ep.query and not ep.fragment
              and not ep.netloc.count("@") and 0 < len(header) < 4096, "aca_endpoint")
        local = ipaddress.ip_address("127.0.0.1" if ep.hostname == "localhost" else ep.hostname)
        check(local.is_loopback or local.is_link_local, "aca_address")
        query = url.urlencode({"api-version": "2019-08-01", "resource": RESOURCE, "client_id": self.client})
        return raw("GET", str(local), ep.path + "?" + query, None, {"X-IDENTITY-HEADER": header},
                   port=ep.port or 80, local=True, limit=65536)

    def bearer(self):
        now = time.monotonic()
        if now >= self.until:
            try:
                status, _, data = self.request()
                check(status == 200, "identity")
                reply = json.loads(data)
                token = reply["access_token"]
                check(reply["token_type"].lower() == "bearer" and token and not re.search(r"\s", token),
                      "identity_claims")
                ttl = (int(reply["expires_in"]) if "expires_in" in reply
                       else int(reply["expires_on"]) - int(time.time()))
                check(ttl > 60, "identity_expiry")
            except Fault:
                raise
            except Exception:
                raise Fault("identity") from None
            self.token = token
            self.until = now + min(600, ttl - 60)
        return "Bearer " + self.token


class Replica:
    def __init__(self, account, container, identity, report=None):
        check(re.fullmatch(r"[a-z0-9]{3,24}", account), "storage_account")
        check(container in ("evidence", "state"), "storage_container")
        self.host = account + ".blob.core.windows.net"
        self.container, self.identity, self.report = container, identity, report
        self.server_time = None
        self.stats = dict(writes=0, reads=0, conflicts=0, errors=0, bytes_read=0, bytes_written=0)

    def transfer(self, key, data=None, etag=None):
        check(len(key) <= 850 and all(slug(v) for v in key.split("/")), "blob_path")
        check(data is None or 0 < len(data) <= MAX, "blob_size")
        check(etag is None or self.container == "state" and data is not None
              and re.fullmatch(r'"[0-9A-Za-z]+"', etag), "etag_scope")
        method = "GET" if data is None else "PUT"
        path = "/" + self.container + "/" + key
        for attempt in range(1 if etag is not None else 3):
            start = time.monotonic_ns()
            code = 0
            try:
                h = {"x-ms-version": API, "x-ms-date": email.utils.formatdate(usegmt=True),
                     "Authorization": self.identity.bearer()}
                if method == "PUT":
                    h.update({"x-ms-blob-type": "BlockBlob", "Content-Type": "application/octet-stream",
                              "Content-MD5": base64.b64encode(hashlib.md5(data, usedforsecurity=False).digest()).decode()})
                    if etag is None:
                        h["If-None-Match"] = "*"
                    else:
                        h["If-Match"] = etag
                code, fields, body = raw(method, self.host, path, data, h)
                date = fields.get("date")
                self.server_time = int(email.utils.parsedate_to_datetime(date).timestamp()) if date else None
                if code == 401:
                    self.identity.until = 0
                if code in (401, 408, 429, 500, 502, 503, 504):
                    raise Fault("retryable_http")
                if method == "PUT" and code in (409, 412) and fields.get("x-ms-error-code") in (
                        "BlobAlreadyExists", "ConditionNotMet", "TargetConditionNotMet"):
                    self.stats["conflicts"] += 1
                    return None
                if method == "GET" and code == 404 and fields.get("x-ms-error-code") == "BlobNotFound":
                    return None
                check(code == (201 if method == "PUT" else 200), "blob_status")
                field = "x-ms-request-server-encrypted" if method == "PUT" else "x-ms-server-encrypted"
                check(fields.get(field, "").lower() == "true", "sse_unconfirmed")
                check(fields.get("etag") and fields.get("x-ms-request-id"), "no_blob_receipt")
                self.stats["writes" if method == "PUT" else "reads"] += 1
                self.stats["bytes_written" if method == "PUT" else "bytes_read"] += len(data or body)
                return body, fields["etag"]
            except Fault as e:
                self.stats["errors"] += 1
                if e.code not in ("retryable_http", "short_read", "transport", "identity") or attempt == 2 or etag is not None:
                    raise
            finally:
                if self.report:
                    self.report(method, code, time.monotonic_ns() - start, len(data or b""))
            time.sleep(0.5 * (2 ** attempt))

    def put(self, key, data):
        return self.transfer(key, data) is not None

    def get(self, key):
        response = self.transfer(key)
        check(response is not None, "missing")
        return response[0]

    def compare_and_set(self, key, version, data):
        check(self.container == "state" and version, "state_only")
        saved = self.transfer(key, data, version)
        check(saved is not None, "stale_state")
        check(self.transfer(key) == (data, saved[1]), "state_readback")
        return saved[1]


def stores(mode, report=None):
    identity = Identity(mode)
    a, b = os.environ.get("TRG_PRIMARY", ""), os.environ.get("TRG_SECONDARY", "")
    check(a != b, "single_account")
    return (Replica(a, "evidence", identity, report), Replica(b, "evidence", identity, report),
            Replica(a, "state", identity, report))
