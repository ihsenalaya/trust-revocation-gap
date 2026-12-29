# SPDX-License-Identifier: Apache-2.0
"""Single conditional watchdog + two append-only chains, replayable without compute."""
import argparse
from collections import Counter
import datetime as dt
import gzip
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from blob import Fault, MAX, check, sha, slug, stores
from collector import ZERO, SCHEMA, pack, path_for, put_verify, scope, unpack, verify

WATCH = "watchdog.json"
FIELDS = set("id version famille serie version_source question temoin mesure verdict_attendu stimulus "
             "contrat bloc paire ordre tranche source".split())
VERDICTS = ("favorable", "defavorable", "censure", "inconclusif", "invalide")
MAX_PLAN = 32 << 20
BUSY, IDLE, MARGIN = 120, 600, 20
FORMAT = "trg.aks.watchdog/1"


def z(sec):
    check(type(sec) is int, "seconds")
    return dt.datetime.fromtimestamp(sec, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(utc):
    instant = dt.datetime.strptime(utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    sec = int(instant.timestamp())
    check(z(sec) == utc, "timestamp")
    return sec


def digest(value):
    check(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "digest")
    return value


def unique(entries):
    row = dict(entries)
    check(len(row) == len(entries), "duplicate_field")
    return row


class Plan:
    def __init__(self, data, pin):
        check(0 < len(data) <= MAX_PLAN and sha(data) == digest(pin), "plan_pin")
        self.data, self.pin = data, pin
        self.rows = []
        ids, batch, size = set(), 0, 0
        for n, line in enumerate(data.splitlines(), 1):
            row = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
            check(FIELDS <= set(row) and type(row["ordre"]) is int and row["ordre"] == n, "plan_order")
            for key in ("id", "version", "bloc"):
                slug(row[key])
            check(row["id"] not in ids, "duplicate_id")
            ids.add(row["id"])
            part = row["tranche"]
            check(type(part) is int and part > 0 and part in (batch, batch + 1), "plan_batch")
            if part != batch:
                batch, size = part, 0
            size += 1
            check(size <= 3, "batch_too_large")
            self.rows.append(row)
        check(self.rows, "empty_plan")


def derive(plan, previous, event):
    """Pure state machine. Only finish advances progress. UTC comes from Blob, never argv."""
    op, now = event["op"], event["at"]
    check(isinstance(now, int) and not isinstance(now, bool), "clock")
    stamp = z(now)
    if previous is None:
        check(op == "init" and event["plan"] == plan.pin and event["prev"] == ZERO, "init")
        end = parse(event["limit"])
        check(now + MARGIN < end, "limit")
        return dict(schema=FORMAT, campaign=slug(event["campaign"]), plan=plan.pin, total=len(plan.rows),
                    utcLimit=z(end), progressUTC=stamp, progress=0, stop=False,
                    leaseUTC=z(min(now + IDLE, end)), updatedUTC=stamp, phase="idle", seq=1,
                    epoch=0, owner=None, active=None, batch=None)
    w = previous
    check(w["schema"] == FORMAT and w["plan"] == plan.pin and w["total"] == len(plan.rows)
          and w["head"] == event["prev"] and now >= parse(w["updatedUTC"]), "history")
    check(w["phase"] != "closed", "closed")
    nxt = {k: v for k, v in w.items() if k != "head"}
    nxt.update(seq=w["seq"] + 1, updatedUTC=stamp)
    end, lease = parse(w["utcLimit"]), parse(w["leaseUTC"])
    row = plan.rows[w["progress"]]
    if op == "stop":
        check(not w["stop"], "stopped")
        slug(event["reason"])
        # Preserve the identity of any interrupted attempt. No further work until re-armed.
        nxt.update(stop=True, owner=None, leaseUTC=stamp, phase="stopped")
        return nxt
    check(now + MARGIN < end, "utc_limit")
    actor = digest(event["owner"])
    check(actor != ZERO, "bad_owner")
    if op in ("resume", "acquire"):
        if op == "resume":
            check((w["stop"] or now >= lease) and event["arm"] == sha(pack(w)), "not_armed")
            check(event.get("interrupted") == w["active"], "incorrect_interruption")
        else:
            check(not w["stop"] and now + MARGIN < lease and w["phase"] == "idle"
                  and not w["owner"] and not w["active"], "lease_unavailable")
        nxt.update(stop=False, phase="leased", batch=row["tranche"], owner=actor, active=None,
                   epoch=w["epoch"] + 1, leaseUTC=z(min(now + BUSY, end)))
        return nxt
    check(not w["stop"] and now + MARGIN < lease and w["owner"] == actor
          and w["phase"] == "leased" and w["batch"] == row["tranche"], "lease_expired_or_foreign")
    nxt["leaseUTC"] = z(min(now + BUSY, end))
    if op == "heartbeat":
        return nxt
    if op == "release":
        check(not w["active"], "attempt_active")
        nxt.update(phase="idle", owner=None, batch=None, leaseUTC=z(min(now + IDLE, end)))
        return nxt
    if op == "claim":
        check(not w["active"], "attempt_active")
        attempt = f'a{w["epoch"]:08d}-{row["ordre"]:08d}'
        nxt["active"] = scope(w["campaign"], row["version"], row["bloc"], row["id"], attempt)
        return nxt
    check(op == "finish" and w["active"] and event["ids"] == w["active"] and
          event["verdict"] in VERDICTS and digest(event["manifest"]), "invalid_finish")
    progress = w["progress"] + 1
    nxt.update(progress=progress, progressUTC=stamp, active=None)
    if progress == len(plan.rows):
        nxt.update(stop=True, phase="closed", leaseUTC=stamp, owner=None, batch=None)
    elif plan.rows[progress]["tranche"] != w["batch"]:
        nxt.update(phase="idle", owner=None, batch=None, leaseUTC=z(min(now + IDLE, end)))
    return nxt

class Registry:
    def __init__(self, peers, campaign, pin):
        self.a, self.b, self.state = peers
        self.campaign = slug(campaign)
        self.pin = digest(pin)
        self.prefix = "trg/control/v1/" + self.campaign + "/"
        self.plan_key = self.prefix + "plan/" + self.pin + ".gz"

    def both(self, key, data):
        for p in (self.a, self.b):
            put_verify(p, key, data)

    def plan(self):
        value = self.a.get(self.plan_key)
        check(value == self.b.get(self.plan_key), "plan_divergence")
        with gzip.GzipFile(fileobj=io.BytesIO(value)) as f:
            return Plan(f.read(MAX_PLAN + 1), self.pin)

    def read(self):
        reply = self.state.transfer(WATCH)
        now = self.state.server_time
        check(type(now) is int, "no_server_date")
        if reply is None:
            return None, None, now
        raw, etag = reply
        w = unpack(raw)
        check(w["campaign"] == self.campaign and w["plan"] == self.pin and w["schema"] == FORMAT, "wrong_watchdog")
        return w, etag, now

    def event_key(self, seq, head):
        return self.prefix + f"events/{seq:012d}/" + digest(head) + ".json"

    def entry(self, seq, head):
        key = self.event_key(seq, head)
        body = self.a.get(key)
        check(sha(body) == head and self.b.get(key) == body, "history_divergence")
        return unpack(body)

    def current(self):
        w, etag, now = self.read()
        check(w is not None, "not_initialized")
        row = self.entry(w["seq"], w["head"])
        check(dict(row["after"], head=w["head"]) == w, "head_divergence")
        return w, etag, now

    def commit(self, plan, w, etag, event):
        after = derive(plan, w, event)
        body = pack(dict(event=event, after=after))
        head = sha(body)
        self.both(self.event_key(after["seq"], head), body)
        exposed = pack(dict(after, head=head))
        current, current_etag, now = self.read()
        check(current == w and etag == current_etag, "concurrent_change")
        check(0 <= now - event["at"] < 10, "slow_candidate")
        if event["op"] not in ("stop", "resume", "init"):
            check(now + 10 < parse(w["leaseUTC"]), "late_candidate")
        if event["op"] != "stop":
            check(now + 10 < parse(after["utcLimit"]), "late_candidate")
        if w is None:
            check(self.state.put(WATCH, exposed) and self.state.get(WATCH) == exposed, "initialization_race")
        else:
            self.state.compare_and_set(WATCH, etag, exposed)
        # A lost response must be reconciled via status. Never replay a
        # transition blindly or treat a staged event as a committed record.
        return unpack(exposed)

    def init(self, data, limit):
        plan = Plan(data, self.pin)
        compressed = gzip.compress(data, compresslevel=5, mtime=0)
        check(len(compressed) <= MAX, "plan_too_large")
        self.both(self.plan_key, compressed)
        old, _, now = self.read()
        check(old is None, "already_initialized")
        return self.commit(plan, None, None, dict(op="init", at=now, limit=limit, prev=ZERO,
                                                   campaign=self.campaign, plan=self.pin))

    def evidence(self, ids, pin):
        digest(pin)
        ref = self.state.get(path_for(ids) + "/commit.json")
        check(ref == pack(dict(schema=SCHEMA, ids=ids, manifest_sha256=pin, replicas=2)), "scope_commit")
        check(verify(self.a, ids, pin) == verify(self.b, ids, pin), "disagree")

    def change(self, op, owner=None, **fields):
        plan = self.plan()
        if op == "finish":
            # Other heartbeats may be required while checking a large manifest.
            self.evidence(fields["ids"], fields["manifest"])
        if op == "resume":
            self.history(plan, deep=False)
        old, etag, now = self.current()
        event = dict(fields, op=op, prev=old["head"], at=now)
        if op != "stop":
            event["owner"] = owner
        if op == "resume":
            event["interrupted"] = old["active"]
        return self.commit(plan, old, etag, event)

    def history(self, plan, deep):
        watch, _, _ = self.current()
        head, chain = watch["head"], []
        for n in range(watch["seq"], 0, -1):
            item = self.entry(n, head)
            chain.append((head, item))
            head = item["event"]["prev"]
        check(head == ZERO, "missing_genesis")
        previous, finished, interrupted = None, [], []
        for head, item in reversed(chain):
            event = item["event"]
            out = derive(plan, previous, event)
            check(out == item["after"], "bad_transition")
            previous = dict(out, head=head)
            if event["op"] == "resume" and event["interrupted"]:
                interrupted.append(event["interrupted"])
            if event["op"] == "finish":
                if deep:
                    self.evidence(event["ids"], event["manifest"])
                finished.append(event)
        check(watch == previous == self.read()[0] and len(finished) == watch["progress"], "unstable_history")
        return watch, finished, interrupted

    def seal(self):
        watch, finished, interrupted = self.history(self.plan(), deep=True)
        check(watch["stop"], "still_running")
        result = dict(schema=FORMAT, campaign=watch["campaign"], plan=watch["plan"], head=watch["head"],
                      committed_events=watch["seq"], covered=watch["progress"], planned=watch["total"],
                      interrupted=len(interrupted), unresolved=watch["active"],
                      verdicts=dict(Counter(f["verdict"] for f in finished)), phase=watch["phase"])
        key = self.prefix + "seals/" + watch["head"] + ".json"
        self.both(key, pack(result))
        return result

def ticket(path, create):
    check(path and path.is_absolute(), "private_ticket")
    if create:
        # Never pass the ticket on argv or stdout. Use an owned private RAM mount.
        with path.open("xb") as f:
            f.write(secrets.token_bytes(32))
            f.flush()
            os.fsync(f.fileno())
    meta = path.lstat()
    check(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and meta.st_nlink == 1
          and meta.st_mode & 0o077 == 0 and meta.st_size == 32, "ticket_permissions")
    return sha(path.read_bytes())


def describe(w):
    return {k: v for k, v in w.items() if k != "owner"}


def cli():
    p = argparse.ArgumentParser()
    p.add_argument("op", choices=("init", "status", "acquire", "claim", "heartbeat", "finish", "release",
                                   "stop", "resume", "seal"))
    p.add_argument("--ticket", type=Path)
    p.add_argument("--plan", type=Path)
    p.add_argument("--limit")
    p.add_argument("--arm")
    p.add_argument("--reason")
    p.add_argument("--manifest")
    p.add_argument("--verdict", choices=VERDICTS)
    p.add_argument("--attempt")
    args = p.parse_args()
    reg = Registry(stores(os.environ.get("TRG_IDENTITY", "wi")), os.environ["TRG_CAMPAIGN"],
                   os.environ["TRG_PLAN_SHA256"])
    if args.op == "init":
        check(args.plan and args.plan.stat().st_size <= MAX_PLAN, "missing_plan")
        return describe(reg.init(args.plan.read_bytes(), args.limit))
    if args.op == "seal":
        return reg.seal()
    if args.op == "status":
        w, _, now = reg.current()
        result = dict(describe(w), snapshot_sha256=sha(pack(w)), serverUTC=z(now),
                      expired=now >= parse(w["leaseUTC"]))
        if args.ticket:
            result["mine"] = ticket(args.ticket, False) == w["owner"]
        return result
    if args.op == "stop":
        return describe(reg.change("stop", reason=slug(args.reason)))
    owner = ticket(args.ticket, args.op in ("acquire", "resume"))
    fields = {}
    if args.op == "resume":
        fields = dict(arm=digest(args.arm))
    if args.op == "finish":
        w, _, now = reg.current()
        check(w["owner"] == owner and w["active"] and args.attempt == w["active"]["attempt"]
              and now + MARGIN < parse(w["leaseUTC"]), "missing_attempt")
        fields = dict(ids=w["active"], manifest=digest(args.manifest), verdict=args.verdict)
    return describe(reg.change(args.op, owner, **fields))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(pack(cli()).decode())
    except Exception as e:
        sys.exit(e.code if isinstance(e, Fault) else "orchestration_failed")
