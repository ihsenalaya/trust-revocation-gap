# SPDX-License-Identifier: Apache-2.0
"""Single collector on a dedicated AKS disk. Data arrive only on stdin."""
import argparse
import hashlib
import os
from pathlib import Path
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import monitor as mon
from blob import Fault, check, sha, stores
from collector import Attempt, CHUNK, expectation, folder, pack, restore, scope
from orchestrate import MARGIN, Registry, VERDICTS, describe, digest, parse, ticket


def gate(reg, actor):
    w, _, now = reg.current()
    check(w["owner"] == actor and not w["stop"] and w["phase"] == "leased" and
          now + MARGIN < min(parse(w["leaseUTC"]), parse(w["utcLimit"])), "inactive")
    return w


def producer_ok(ids):
    if mon.threshold(mon.usage(), 85):
        mon.interrupt("capacity")
    check(not mon.state("stop.json") and mon.active() == ids, "interrupted")
    sample = mon.state("watch.json")
    check(sample.get("boot") == sha(Path("/proc/sys/kernel/random/boot_id").read_bytes()) and
          0 <= time.monotonic_ns() - sample.get("mono", 0) <= 75 * 10**9, "no_monitor")


def data_guard(reg, actor):
    w = gate(reg, actor)
    ids = w["active"]
    check(ids and ids == mon.active(), "no_active_attempt")
    producer_ok(ids)
    return ids


def upload(reg, actor, length, checksum):
    """Fixed-size records make it possible to resubmit an identical stream after a disconnect."""
    expected = expectation((length + CHUNK - 1) // CHUNK, length, digest(checksum))
    ids = data_guard(reg, actor)
    with Attempt(mon.ROOT, ids, stores("wi", mon.transfer)) as ledger:
        done, wake = threading.Event(), threading.Event()

        def pump():
            # Only records with a complete durable journal are visible up to this high water mark.
            while not done.is_set():
                try:
                    urgent = mon.threshold(mon.usage(), 75)
                    if mon.state("stop.json"):
                        return
                    sent = ledger.flush(limit=(8 if urgent else 1) * CHUNK, upto=ledger.count)
                    if urgent and sent:
                        continue
                except (Fault, OSError):
                    # Keep unsent payloads. seal() will require a successful replay.
                    pass
                wake.wait(0.5 if urgent else 2.0)
                wake.clear()

        writer = threading.Thread(target=pump, daemon=True)
        writer.start()
        remaining, h = length, hashlib.sha256()
        try:
            for n in range(1, expected["count"] + 1):
                producer_ok(ids)
                size = min(CHUNK, remaining)
                data = sys.stdin.buffer.read(size)
                check(len(data) == size, "producer_short")
                producer_ok(ids)
                ledger.add(n, data)
                if mon.threshold(mon.usage(), 75):
                    wake.set()
                h.update(data)
                remaining -= size
            check(not sys.stdin.buffer.read(1) and h.hexdigest() == checksum, "source_mismatch")
        finally:
            done.set()
            wake.set()
            if mon.state("stop.json"):
                ledger.interrupt("protect")
            else:
                writer.join()
        check(data_guard(reg, actor) == ids, "superseded")
        pin = ledger.seal(expected)
        check(data_guard(reg, actor) == ids, "lost_lease")
        return dict(ids=ids, manifest_sha256=pin, stream=expected)


def complete(reg, actor, args):
    ids = data_guard(reg, actor)
    check(ids["attempt"] == args.attempt, "wrong_attempt")
    check(args.verdict in VERDICTS, "verdict")
    with Attempt(mon.ROOT, ids, stores("wi")) as ledger:
        check(sha((ledger.root / "manifest.json").read_bytes()) == digest(args.manifest)
              and not (ledger.root / "incomplete.json").exists(), "no_local_manifest")
        plan = reg.plan()
        w = reg.change("finish", actor, ids=ids, verdict=args.verdict, manifest=args.manifest)
    with mon.lock():
        check(mon.active() == ids, "boundary")
        mon.replace_state("active.json", {})
        # Keep extension fenced if the scientific block spans slice boundaries.
        if w["phase"] == "closed" or (w["phase"] == "idle" and
                                     plan.rows[w["progress"]]["bloc"] != ids["block"]):
            mon.replace_state("block.json", {})
    return describe(w)


def acquire(reg, args):
    with mon.lock():
        mon.ready()
        check(not mon.active() or args.arm, "busy")
        check(not mon.threshold(mon.usage(), 75), "buffer_pressure")
        actor = ticket(args.ticket, True)
        mon.replace_state("block.json", dict(start_ns=time.time_ns()))
        if args.arm:
            old, _, _ = reg.current()
            check(mon.active() in (None, old["active"]), "different_active")
            w = reg.change("resume", actor, arm=digest(args.arm))
            mon.replace_state("active.json", {})
        else:
            w = reg.change("acquire", actor)
        return describe(w)


def claim(reg, actor):
    with mon.lock():
        check(mon.in_block() and not mon.active(), "no_block")
        check(not mon.threshold(mon.usage(), 85) and not mon.state("stop.json"), "unsafe")
        gate(reg, actor)
        w = reg.change("claim", actor)
        mon.replace_state("active.json", dict(ids=w["active"]))
        return describe(w)


def recover_local(reg):
    # Reconcile a lost finish response only at a proven boundary. Never reopen
    # an incomplete or expired trial and never delete its filesystem.
    with mon.lock():
        plan = reg.plan()
        w, events, _ = reg.history(plan, deep=True)
        check(w["phase"] in ("closed", "idle") and not w["active"] and not mon.state("resize.json"),
              "not_boundary")
        if mon.active():
            check(events and mon.active() == events[-1]["ids"], "pending")
            mon.replace_state("active.json", {})
        i = w["progress"]
        check(i in (0, len(plan.rows)) or (plan.rows[i-1]["tranche"] != plan.rows[i]["tranche"]
              and plan.rows[i-1]["bloc"] != plan.rows[i]["bloc"]), "inside_block")
        check(not any((mon.ROOT / "trg/v1").glob("*/*/*/*/*/segments/*.gz")), "pending_payloads")
        mon.replace_state("block.json", {})
        return dict(safe_boundary=True, progress=i, committed=w["head"])


def cli():
    p = argparse.ArgumentParser()
    p.add_argument("op", choices=("acquire", "claim", "ingest", "finish", "boundary", "restore-b"))
    p.add_argument("--ticket", type=Path)
    p.add_argument("--arm")
    p.add_argument("--size", type=int)
    p.add_argument("--sha256")
    p.add_argument("--version")
    p.add_argument("--block")
    p.add_argument("--trial")
    p.add_argument("--attempt")
    p.add_argument("--manifest")
    p.add_argument("--verdict", choices=VERDICTS)
    args = p.parse_args()
    mon.environment()
    peers = stores("wi", mon.transfer)
    campaign = os.environ["TRG_CAMPAIGN"]
    if args.op == "restore-b":
        with mon.lock():
            check(not mon.in_block() and not mon.state("resize.json"), "busy")
            _, claim_obj, pv = mon.topology()
            mon.mounted(claim_obj, pv, mon.usage())
            ids = scope(campaign, args.version, args.block, args.trial, args.attempt)
            root = folder(mon.ROOT / "restored")
            return restore(peers[1], ids, digest(args.manifest), root / args.manifest)
    reg = Registry(peers, campaign, os.environ["TRG_PLAN_SHA256"])
    if args.op == "boundary":
        return recover_local(reg)
    if args.op == "acquire":
        return acquire(reg, args)
    actor = ticket(args.ticket, False)
    if args.op == "claim":
        return claim(reg, actor)
    if args.op == "finish":
        return complete(reg, actor, args)
    return upload(reg, actor, args.size, args.sha256)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(pack(cli()).decode())
    except Exception as exc:
        sys.exit(exc.code if isinstance(exc, Fault) else "collector_error")
