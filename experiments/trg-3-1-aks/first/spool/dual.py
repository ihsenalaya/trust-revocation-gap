# SPDX-License-Identifier: Apache-2.0
"""Deux copies indépendantes de segments q1, sans écrasement ni suppression."""
import base64
import email.utils
import hashlib
import http.client
import json
import os
import re
import ssl
import threading
import time
from urllib.parse import urlencode

TOKEN = "/var/run/trg/azure/token"
CONTAINER = "trg-qualification-01"
LIMIT = 5 << 20
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
RETRY = (408, 429, 500, 502, 503, 504)
CONFLICT = ("BlobAlreadyExists", "ConditionNotMet", "TargetConditionNotMet")
_cache = {}
_lock = threading.Lock()


class Fault(Exception):
    """Le texte et code sont publics. Ne jamais journaliser les variables locales."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _check(ok, code):
    if not ok:
        raise Fault(code)


def _config():
    tenant = os.environ.get("AZURE_TENANT_ID", "").lower()
    stores = tuple((os.environ.get(k, ""), os.environ.get(k+"_CLIENT_ID", "").lower())
                   for k in ("TRG_PRIMARY", "TRG_SECONDARY"))
    for value in (tenant, stores[0][1], stores[1][1]):
        _check(re.fullmatch(UUID, value) and value.strip("0-"), "identity_config")
    _check(len({tenant, stores[0][1], stores[1][1]}) == 3, "identity_collision")
    _check(stores[0][0] != stores[1][0] and all(re.fullmatch("[a-z0-9]{3,24}", s[0]) for s in stores),
           "storage_config")
    return tenant, stores


def _request(method, host, path, headers, body, limit):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(host, 443, timeout=5, context=ctx)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        fields = {k.lower(): v for k,v in response.getheaders()}
        chunk = response.read(limit+1)
        _check(len(chunk) <= limit, "oversize")
        if "content-length" in fields:
            _check(str(len(chunk)) == fields["content-length"], "short_read")
        return response.status, fields, chunk
    except ssl.SSLCertVerificationError:
        raise Fault("tls") from None
    except (OSError, http.client.HTTPException):
        raise Fault("transport") from None
    finally:
        conn.close()


def _bearer(tenant, client):
    # Le même subject AKS est autorisé par deux fédérations distinctes.
    with _lock:
        now = time.monotonic()
        entry = _cache.get((tenant,client))
        if entry and now < entry[0]:
            return entry[1]
        with open(TOKEN, "rb") as f:
            raw = f.read(32769)
        _check(len(raw) <= 32768 and re.fullmatch(rb"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}",raw.strip()),
               "federation_file")
        form = urlencode(dict(client_id=client, grant_type="client_credentials",
                              scope="https://storage.azure.com/.default",
                              client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                              client_assertion=raw.strip().decode("ascii"))).encode("ascii")
        code, _, data = _request("POST", "login.microsoftonline.com", "/"+tenant+"/oauth2/v2.0/token",
                                 {"Content-Type":"application/x-www-form-urlencoded"}, form, 65536)
        _check(code not in RETRY, "retry_identity")
        _check(code == 200, "identity_denied")
        reply = json.loads(data)
        token = reply["access_token"]
        _check(reply["token_type"].lower() == "bearer" and type(token) is str and
               0 < len(token) < 32768 and re.fullmatch("[A-Za-z0-9._~+/=-]+",token), "token_format")
        ttl = int(reply["expires_in"])
        _check(ttl > 90, "token_expired")
        auth = "Bearer "+token
        _cache[tenant,client] = now + min(600, ttl-90), auth
        return auth


def _transfer(tenant, replica, name, payload=None):
    account, client = replica
    write = payload is not None
    host = account+".blob.core.windows.net"
    path = "/"+CONTAINER+"/"+name
    for attempt in range(3):
        try:
            auth = _bearer(tenant, client)
            headers = {"Authorization":auth, "x-ms-version":"2023-11-03",
                       "x-ms-date":email.utils.formatdate(usegmt=True)}
            if write:
                digest = hashlib.md5(payload, usedforsecurity=False).digest()
                headers.update({"Content-Type":"application/octet-stream", "If-None-Match":"*",
                                "Content-MD5":base64.b64encode(digest).decode("ascii"),
                                "x-ms-blob-type":"BlockBlob"})
            status, h, body = _request("PUT" if write else "GET", host, path, headers, payload,
                                       65536 if write else LIMIT)
            if status == 401:
                with _lock:
                    if _cache.get((tenant,client), (None,None))[1] == auth:
                        _cache.pop((tenant,client), None)
                raise Fault("retry_auth")
            _check(status not in RETRY, "retry_storage")
            if write and status in (409,412):
                _check(h.get("x-ms-error-code") in CONFLICT, "storage_conflict")
                return None
            _check(status == (201 if write else 200), "storage_status")
            sse = "x-ms-request-server-encrypted" if write else "x-ms-server-encrypted"
            _check(h.get(sse, "").lower() == "true" and h.get("etag") and h.get("x-ms-request-id"),
                   "storage_receipt")
            if not write:
                _check(h.get("x-ms-blob-type") == "BlockBlob", "blob_type")
            return h["etag"], body
        except Fault as exc:
            if attempt == 2 or exc.code not in ("retry_identity", "retry_storage", "retry_auth",
                                                "short_read", "transport"):
                raise
            time.sleep(0.25 * (2**attempt))


def put(name: str, raw: bytes) -> str:
    """Retourne SHA-256 seulement après deux GET exacts. Un refus peut laisser une copie."""
    try:
        _check(type(name) is str and 4 <= len(name) <= 850 and name.startswith("q1/")
               and all(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", part)
                       and not part.endswith(".") for part in name.split("/")), "blob_name")
        _check(type(raw) is bytes and 0 < len(raw) <= LIMIT, "blob_size")
        tenant, replicas = _config()
        versions = []
        for replica in replicas:
            created = _transfer(tenant, replica, name, raw)
            if created is None:
                # Ne pas propager à l'autre compte une collision constatée sur le premier.
                etag, current = _transfer(tenant, replica, name)
                _check(current == raw, "divergence")
            else:
                etag, _ = created
            versions.append(etag)
        for replica, expected in zip(replicas, versions):
            etag, current = _transfer(tenant, replica, name)
            _check(current == raw, "divergence")
            _check(etag == expected, "version_changed")
        return hashlib.sha256(raw).hexdigest()
    except Fault:
        raise
    except Exception:
        raise Fault("dual_unverified") from None
