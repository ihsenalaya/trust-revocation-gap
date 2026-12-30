# SPDX-License-Identifier: Apache-2.0
"""Single-target AKS emergency brake. Python 3.10 Azure Automation, standard library.
The state machine and its tests do not require a cloud SDK or any credentials.
"""
import base64
from dataclasses import dataclass, replace
import datetime as dt
import email.utils
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import ssl
import time
import urllib.parse

# Substitute only after private approval. This version cannot arm itself.
BINDING = "__TRG_POWER_CONFIG_B64__"
CAMPAIGN = "trg31aks-19d3b7b-261229"
GROUP = "rg-" + CAMPAIGN
AKS = "aks-trg31-19d3b7b"
TYPE = "Microsoft.ContainerService/managedClusters"
ACCOUNT = "trg31apr19d3b7b261229"
ARM = "management.azure.com"
BLOB = ACCOUNT + ".blob.core.windows.net"
AUDIENCE = {"arm": "https://" + ARM + "/", "blob": "https://storage.azure.com/"}
API = "?api-version=2025-10-01"
PLAN = "40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52"
START = "2026-12-29T22:00:00Z"
END = "2027-01-05T22:00:00Z"
GUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
HASH = r"[a-f0-9]{64}"
POLL = 15
MAX_POSTS = 4
HARD_TIMEOUT = 600
HEALTH_LIMIT = 900
LEASE_FIELDS = set(("schema campaign plan total utcLimit progressUTC progress stop leaseUTC "
                    "updatedUTC phase seq epoch owner active batch head").split())


def need(ok):
    if not ok:
        raise ValueError("unverified")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def key(text):
    return sha(text.lower().encode("ascii"))


def pack(x):
    return json.dumps(x, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def unique(items):
    result = dict(items)
    need(len(result) == len(items))
    return result


def decode(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=lambda _: need(False))
    need(type(obj) is dict)
    return obj


def digest(s):
    need(type(s) is str and re.fullmatch(HASH, s) and s != "0"*64)
    return s


def guid(s):
    need(type(s) is str and re.fullmatch(GUID, s) and s.strip("0-"))
    return s


def count(n, lo, hi):
    need(type(n) is int and lo <= n <= hi)
    return n


def utc(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ts(s):
    need(type(s) is str and len(s) == 20)
    n = int(dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp())
    need(utc(n) == s)
    return n


@dataclass(frozen=True)
class Config:
    subscription: str
    tenant: str
    client: str
    principal: str
    uid: str
    mode: str
    armed: int
    startup: int
    cutoff: int
    initial: str
    start_count: int
    allowance: int

    @property
    def root(self):
        return "/subscriptions/" + self.subscription + "/resourceGroups/" + GROUP

    @property
    def path(self):
        return self.root + "/providers/" + TYPE + "/" + AKS

    @property
    def guard(self):
        return self.root + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"


def config(obj):
    required = ("subscription tenant client principal campaign plan cluster_uid_sha256 mode "
                "armed_at provisioning_until stop_at initial_sha256 start_count allowance")
    need(set(obj) == set(required.split()) and obj["campaign"] == CAMPAIGN and obj["plan"] == PLAN)
    ids = [guid(obj[k]) for k in ("subscription", "tenant", "client", "principal")]
    need(len(set(ids)) == 4)
    mode = obj["mode"]
    need(mode in ("watch", "rescue"))
    uid = obj["cluster_uid_sha256"]
    if uid != "":
        digest(uid)
    armed, startup, cutoff = [ts(obj[k]) for k in ("armed_at", "provisioning_until", "stop_at")]
    need(ts(START) <= armed <= startup <= cutoff and armed < cutoff <= ts(END)-HARD_TIMEOUT)
    # Every tranche has its own fixed, non-renewable authorization window.
    need(startup-armed <= 900 and cutoff-armed <= 7200)
    need(uid or startup > armed)
    first = digest(obj["initial_sha256"])
    n = count(obj["start_count"], 0, 897)
    allowance = count(obj["allowance"], 0, min(3, 898-n))
    return Config(*ids, uid, mode, armed, startup, cutoff, first, n, allowance)


@dataclass(frozen=True)
class Lease:
    seq: int
    epoch: int
    progress: int
    when: int
    update: int
    expires: int
    limit: int
    head: str
    stamp: str
    owner: str
    batch: int
    active: str


def lease(c, prior, raw, now):
    """Check the existing state/watchdog.json projection. No candidate becomes proof on its own."""
    need(type(raw) is bytes and 0 < len(raw) <= 16384)
    x = decode(raw)
    need(pack(x) == raw and set(x) == LEASE_FIELDS and x["schema"] == "trg.aks.watchdog/1"
         and x["campaign"] == CAMPAIGN and x["plan"] == PLAN and count(x["total"], 898, 898))
    if x["stop"] is True:
        return prior, "STOP_REQUESTED"
    need(x["stop"] is False and x["phase"] in ("idle", "leased"))
    seq, epoch = count(x["seq"], 1, 10**12-1), count(x["epoch"], 0, 99999999)
    n = count(x["progress"], 0, 897)
    need(c.start_count <= n <= c.start_count + c.allowance and seq > epoch)
    progress, updated, expires, limit = [ts(x[k]) for k in ("progressUTC", "updatedUTC", "leaseUTC", "utcLimit")]
    busy = x["phase"] == "leased"
    need(ts(START) <= progress <= updated <= now and updated < expires <= limit <= ts(END)
         and c.cutoff <= limit
         and expires == min(limit, updated + (120 if busy else 600)))
    owner, batch, active = x["owner"], x["batch"], x["active"]
    if busy:
        digest(owner)
        count(batch, 1, 352)
        need(epoch > 0)
        if active is not None:
            need(set(active) == {"campaign", "version", "block", "trial", "attempt"}
                 and active["campaign"] == CAMPAIGN and active["attempt"] == f"a{epoch:08d}-{n+1:08d}"
                 and all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}", s) for s in active.values()))
    else:
        need(active is None and owner is None and batch is None)
    current = Lease(seq, epoch, n, progress, updated, expires, limit, digest(x["head"]),
                    sha(raw), owner or "", batch or 0, sha(pack(active)) if active else "")
    if prior is None:
        need(current.stamp == c.initial and n == c.start_count)
    elif seq == prior.seq:
        need(current == prior)
    else:
        # Never turn heartbeat-only traffic, lease extensions or elapsed time into progress.
        steps, delta = seq - prior.seq, n - prior.progress
        need(now < prior.expires and steps > 0 and 0 <= delta <= steps and 0 <= epoch-prior.epoch <= steps
             and updated >= prior.update and limit == prior.limit and current.head != prior.head)
        if epoch == prior.epoch:
            need((not current.owner or current.owner == prior.owner) and
                 (not current.batch or current.batch == prior.batch))
            if prior.active and not delta:
                need(current.active == prior.active)
        if not delta:
            need(progress == prior.when)
        else:
            # No access to evidence A/B: never infer a missed claim or a multi-finish jump.
            need(delta == 1 and prior.active and not current.active and epoch == prior.epoch
                 and progress >= prior.update and (steps != 1 or updated == progress))
    if now >= limit:
        return current, "UTC_LIMIT"
    if now >= expires:
        return current, "LEASE_EXPIRED"
    if now-progress >= HEALTH_LIMIT:
        return current, "LOST_PROGRESS"
    if c.allowance and n == c.start_count + c.allowance:
        return current, "BATCH_FINISHED"
    return current, ""


def target(c, body):
    """Recheck the owner, control-plane identity and exact ARM path on every GET."""
    tags, p = body["tags"], body["properties"]
    need(body["id"].lower() == c.path.lower() and body["type"].lower() == TYPE.lower()
         and body["name"] == AKS and body["location"] == "francecentral"
         and tags["campaign"] == CAMPAIGN and tags["owner"] == "trg31-research"
         and tags["purpose"] == "isolated-lab" and p["nodeResourceGroup"] == GROUP+"-nodes")
    control = c.root + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/trg31-aks-control"
    uai = body["identity"]["userAssignedIdentities"]
    need(body["identity"]["type"] == "UserAssigned" and len(uai) == 1
         and next(iter(uai)).lower() == control.lower())
    if not p.get("resourceUID") and p.get("provisioningState") == "Creating":
        return "", "Creating", None
    uid = p["resourceUID"]
    need(type(uid) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", uid))
    return key(uid), p.get("provisioningState"), (p.get("powerState") or {}).get("code")


@dataclass(frozen=True)
class State:
    seen_absent: bool = False
    uid: str = ""
    last: Lease = None
    cause: str = ""
    first_post: int = 0
    sent: int = 0
    retry_at: int = 0
    stopped: int = 0
    last_time: int = 0
    failures: int = 0
    was_running: bool = False
    post_forbidden: bool = False
    first_ack: bool = False
    saw_healthy: bool = False


@dataclass(frozen=True)
class Action:
    state: State
    kind: str
    reason: str
    delay: int = 0


def trip(s, cause):
    return replace(s, cause=s.cause or cause)


def wait(s, reason, delay=POLL):
    return Action(s, "wait", reason, max(1, delay))


def evaluate(c, s, now, status, body, raw=None, retry=0, clock_ok=True):
    """One pure transition. A stop action authorizes ONE post following this fresh GET."""
    if now < c.armed:
        return Action(s, "fail", "EARLY_JOB")
    if s.last_time and now < s.last_time:
        return Action(s, "fail", "TIME_REGRESSION")
    s = replace(s, last_time=now)
    if now >= c.cutoff:
        s = trip(s, "DEADLINE" if c.mode == "watch" else "RESCUE")
    if not clock_ok:
        s = trip(s, "CLOCK_UNCERTAIN")
    if not s.cause and c.mode == "watch":
        try:
            current, fault = lease(c, s.last, raw, now)
            s = replace(s, last=current)
            if fault:
                s = trip(s, fault)
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            s = trip(s, "LEASE_UNVERIFIED")
    if status != 200:
        s = replace(s, stopped=0, failures=s.failures+1)
        if status == 404 and not s.uid and not c.uid and now < c.startup:
            return wait(replace(s, seen_absent=True, failures=0), "CREATE_PENDING", min(POLL, c.startup-now))
        if status in (0, 401, 408, 409, 429) or 500 <= status < 600:
            if s.failures <= 5:
                return wait(s, "ARM_RECHECK", max(retry, min(2**s.failures, 30)))
        return Action(s, "fail", "TARGET_UNAVAILABLE")
    try:
        uid, provisioning, power = target(c, body)
    except (ValueError, KeyError, AttributeError, TypeError, StopIteration, IndexError):
        return Action(s, "fail", "OWNERSHIP_MISMATCH")
    if not uid and not s.uid and not c.uid and s.seen_absent and now < c.startup:
        return wait(s, "PENDING_UID", min(POLL, c.startup-now))
    pin = s.uid or c.uid
    if not uid or (pin and uid != pin) or (not pin and not s.seen_absent):
        return Action(s, "fail", "INCARNATION_MISMATCH")
    s = replace(s, uid=uid, failures=0)
    if power == "Stopped" and provisioning == "Succeeded":
        if not s.was_running and now < c.startup and not s.cause:
            return wait(s, "START_PENDING", min(POLL, c.startup-now))
        if s.stopped and now-s.stopped >= 5:
            return Action(s, "done", "STOPPED")
        return wait(replace(s, stopped=s.stopped or now), "CONFIRM_STOPPED", 5)
    s = replace(s, stopped=0)
    if provisioning == "Stopping":
        return wait(trip(s, "ALREADY_STOPPING"), "STOPPING", 10)
    if provisioning == "Deleting":
        return Action(s, "fail", "DELETING")
    if provisioning in ("Creating", "Starting") and not s.was_running and now < c.startup:
        # Preserve a latched loss but never issue a speculative /stop while bootstrap is allowed.
        return wait(s, "PROVISIONING", min(POLL, c.startup-now))
    if provisioning in ("Creating", "Starting"):
        s = trip(s, "PROVISIONING_TIMEOUT")
    elif provisioning != "Succeeded" or power != "Running":
        s = trip(s, "ARM_STATE_UNCERTAIN")
    else:
        s = replace(s, was_running=True)
    if not s.cause:
        until = c.cutoff
        if s.last:
            until = min(until, s.last.when+HEALTH_LIMIT, s.last.limit, s.last.expires)
        return wait(replace(s, saw_healthy=True), "WATCH" if c.mode == "watch" else "RESERVE", min(POLL, until-now))
    if s.post_forbidden or s.sent >= MAX_POSTS or now < s.retry_at:
        return wait(s, "AWAIT_STOP", 10)
    return Action(s, "post", s.cause)


def submitted(s, now, status, retry=0):
    """Record a single request, including lost acknowledgements. Always re-read ARM."""
    need(s.cause and s.uid and s.sent < MAX_POSTS and not s.post_forbidden and now >= s.retry_at)
    accepted = status in (200, 202, 204)
    reversible = status in (0, 401, 408, 409, 429) or 500 <= status < 600
    backoff = max(retry, 60 if accepted else min(60, 5*2**s.sent))
    return replace(s, first_post=s.first_post or now, sent=s.sent+1, retry_at=now+backoff,
                   first_ack=accepted if not s.sent else s.first_ack,
                   post_forbidden=not (accepted or reversible))


def broker(endpoint, header, audience, client):
    # Azure Automation's managed-identity broker only. Never fall back to another credential.
    url = urllib.parse.urlsplit(endpoint)
    need(url.scheme == "http" and url.hostname and url.path.startswith("/") and not url.query
         and not url.fragment and "@" not in url.netloc and not url.path.startswith("//")
         and 0 < len(header) < 4096 and "\r" not in header and "\n" not in header)
    addr = ipaddress.ip_address("127.0.0.1" if url.hostname == "localhost" else url.hostname)
    need(addr.is_loopback or addr.is_link_local)
    query = urllib.parse.urlencode({"resource": audience, "client_id": guid(client)})
    return str(addr), url.port or 80, url.path + "?" + query


def check_token(c, kind, data, now):
    # Additional identity cross-check on a token from the local trusted broker.
    # ARM and Blob remain the authorities for authentication and authorization.
    token = data["access_token"]
    need(data["token_type"].lower() == "bearer" and data.get("client_id", c.client).lower() == c.client
         and 0 < len(token) < 65536 and re.fullmatch(r"[a-zA-Z0-9._-]+", token))
    _, payload, _ = token.split(".")
    claims = decode(base64.urlsafe_b64decode(payload+"="*(-len(payload) % 4)))
    allowed = {AUDIENCE[kind].rstrip("/")}
    if kind == "arm":
        allowed.add("https://management.core.windows.net")
    need(claims["aud"].rstrip("/") in allowed and claims["tid"].lower() == c.tenant
         and claims["oid"].lower() == c.principal
         and (claims.get("appid") or claims.get("azp") or "").lower() == c.client
         and claims.get("nbf", 0) <= now < claims["exp"]-60)
    if claims.get("xms_mirid"):
        need(claims["xms_mirid"].lower() == c.guard.lower())
    return token, min(now+300, claims["exp"]-60)


def retry_after(h, now):
    value = h.get("retry-after", "")
    try:
        if value.isdecimal():
            return max(0, int(value))
        if value:
            return max(0, math.ceil(email.utils.parsedate_to_datetime(value).timestamp()-now))
        if h.get("x-ms-retry-after-ms", "").isdecimal():
            return math.ceil(int(h["x-ms-retry-after-ms"])/1000)
    except (ValueError, OverflowError, TypeError):
        return 30
    return 0


def request(client, method, path, headers, limit):
    try:
        client.request(method, path, headers=headers, body=b"" if method == "POST" else None)
        r = client.getresponse()
        h = {k.lower(): v for k, v in r.getheaders()}
        if r.status != 200:
            return r.status, h, b""
        raw = r.read(limit+1)
        need(len(raw) <= limit and int(h.get("content-length", len(raw))) == len(raw))
        return r.status, h, raw
    finally:
        client.close()


class Azure:
    def __init__(self, c):
        self.c = c
        self.cache = {}
        self.drift = False
        self.origin = time.monotonic()
        self.start = time.time()
        self.ssl = ssl.create_default_context()
        self.ssl.minimum_version = ssl.TLSVersion.TLSv1_2

    def now(self):
        wall = time.time()
        elapsed = self.start + time.monotonic() - self.origin
        if abs(wall-elapsed) > 5:
            self.drift = True
        return int(max(wall, elapsed))

    def token(self, kind):
        now = self.now()
        if self.cache.get(kind, ("", 0))[1] <= now:
            secret = os.environ["IDENTITY_HEADER"]
            host, port, path = broker(os.environ["IDENTITY_ENDPOINT"], secret, AUDIENCE[kind], self.c.client)
            status, _, raw = request(http.client.HTTPConnection(host, port, timeout=5), "GET", path,
                                     {"X-IDENTITY-HEADER": secret, "Metadata": "True"}, 65536)
            need(status == 200)
            self.cache[kind] = check_token(self.c, kind, decode(raw), now)
        return "Bearer " + self.cache[kind][0]

    def exchange(self, operation):
        kind = "blob" if operation == "lease" else "arm"
        method, host, path, limit = "GET", ARM, self.c.path+API, 2 << 20
        headers = {"Authorization": self.token(kind)}
        if operation == "lease":
            host, path, limit = BLOB, "/state/watchdog.json", 16384
            headers.update({"x-ms-version": "2023-11-03", "x-ms-date": email.utils.formatdate(usegmt=True),
                            "Cache-Control": "no-cache"})
        elif operation == "stop":
            method, path = "POST", self.c.path+"/stop"+API
        else:
            need(operation == "read")
        client = http.client.HTTPSConnection(host, timeout=6, context=self.ssl)
        code, h, raw = request(client, method, path, headers, limit)
        if code == 401:
            self.cache.pop(kind, None)
        now = self.now()
        if code == 200 and operation != "stop":
            at = email.utils.parsedate_to_datetime(h["date"]).timestamp()
            if abs(now-at) > 10:
                self.drift = True
        if operation == "lease" and code == 200:
            need(h.get("x-ms-server-encrypted") == "true" and h.get("etag"))
        return code, raw, retry_after(h, now)

    def call(self, operation):
        try:
            return self.exchange(operation)
        except Exception:
            # Includes transport, malformed responses, identity mismatch and lost replies.
            # Do not publish exception bodies, tokens, endpoints or customer identifiers.
            return 0, b"", 0

    @staticmethod
    def pause(seconds):
        time.sleep(seconds)


def receipt(s, now):
    """Emit a narrow qualification record only after a real, timely observed loss."""
    if (s.cause != "LOST_PROGRESS" or not s.saw_healthy or not s.first_ack or not s.last
            or not s.stopped or now-s.stopped < 5
            or not 900 <= s.first_post-s.last.when <= 1200
            or not 0 <= now-s.first_post <= 300 or now >= ts(END)):
        return None
    return dict(target="AKS", scope="dedicated", reason="LOST_PROGRESS", state="Stopped",
                last_progress_utc=utc(s.last.when), stop_utc=utc(s.first_post), confirmed_utc=utc(now),
                verified=True, lease_sha256=s.last.stamp, cluster_uid_sha256=s.uid)


def run(c, io, emit):
    """A bounded Azure invocation. Never follow async URLs or take a POST response for proof."""
    s = State()
    started = io.now()
    last_report, last_reason, ready = 0, None, False
    # Relative ceiling is independent of host wall-clock adjustment.
    end = min(c.cutoff+HARD_TIMEOUT, started+7800)
    while io.now() < end:
        raw = None
        if c.mode == "watch" and not s.cause and io.now() < c.cutoff:
            code, data, _ = io.call("lease")
            if code == 200:
                raw = data
            else:
                emit(dict(event="LEASE_READ", status=code, at=utc(io.now())))
        code, data, retry = io.call("read")
        now = io.now()
        if now >= end:
            break
        try:
            body = decode(data) if code == 200 else {}
        except (ValueError, RecursionError):
            body, code = {}, 0
        action = evaluate(c, s, now, code, body, raw, retry, not io.drift)
        s = action.state
        if (not ready and not s.cause and action.reason in ("CREATE_PENDING", "START_PENDING", "WATCH", "RESERVE")
                and (c.mode == "rescue" or (s.last and s.last.expires > now + 20
                     and s.last.when+HEALTH_LIMIT > now + 20))):
            ready = True
            emit(dict(event="READY", mode=c.mode, at=utc(now), stop_at=utc(c.cutoff),
                      cluster_uid_sha256=s.uid, initial_sha256=c.initial, reason=action.reason))
        if action.reason != last_reason or now-last_report >= 60 or code != 200 or action.kind != "wait":
            emit(dict(event="GUARD", mode=c.mode, at=utc(now), action=action.kind, reason=action.reason,
                      cause=s.cause, arm=code, uid_sha256=s.uid, progress=s.last.progress if s.last else None))
            last_report, last_reason = now, action.reason
        if action.kind == "done":
            outcome = dict(event="STOPPED", at=utc(now), mode=c.mode, cause=s.cause, attempts=s.sent,
                           first_request_utc=utc(s.first_post) if s.first_post else None,
                           confirmed_in_300s=bool(s.first_post and now-s.first_post <= 300),
                           cluster_uid_sha256=s.uid)
            if c.mode == "watch":
                outcome["qualification"] = receipt(s, now)
            emit(outcome)
            return True
        if action.kind == "fail":
            return False
        delay = action.delay
        if action.kind == "post":
            before = io.now()
            if before >= end:
                break
            if before-now > 4:
                continue
            result, _, backoff = io.call("stop")
            after = io.now()
            s = submitted(s, before, result, backoff+max(0, after-before))
            emit(dict(event="STOP_POST", reason=s.cause, begin=utc(before), end=utc(after),
                      status=result, attempt=s.sent, accepted=result in (200, 202, 204)))
            delay = 5
        now = io.now()
        # The 300 s scientific threshold does not authorize abandoning an unconfirmed stop.
        if s.first_post:
            end = min(end, s.first_post+HARD_TIMEOUT)
        if now >= end:
            break
        io.pause(min(delay, end-now))
    emit(dict(event="STOP_UNCONFIRMED", mode=c.mode, cause=s.cause, at=utc(io.now()), attempts=s.sent))
    return False


def main():
    def log(entry):
        print("TRG_POWER " + pack(entry).decode("ascii"), flush=True)
    try:
        c = config(decode(base64.b64decode(BINDING, validate=True)))
        if run(c, Azure(c), log):
            return 0
    except Exception:
        log(dict(event="STOP_UNCONFIRMED", cause="RUNTIME_OR_CONFIGURATION"))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
