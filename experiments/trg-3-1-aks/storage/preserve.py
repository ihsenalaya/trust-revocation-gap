# SPDX-License-Identifier: Apache-2.0
"""Explicit finalization of ancillary records. No resume, purge or benchmark action."""
import argparse
import gzip
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import monitor as mon
from blob import Fault, MAX, check, sha, slug, stores
from collector import Attempt, decode, local, pack, put_verify, strict_count, unpack
from orchestrate import Registry


def pair(peers, key, body):
    for dst in peers[:2]:
        put_verify(dst, key, body)


def stage(peers, key, files, prefix):
    previous = "0" * 64
    size = 0
    for i, (name, data) in enumerate(files, 1):
        segment = gzip.compress(data, compresslevel=5, mtime=0)
        check(len(segment) <= MAX, "ancillary_record_too_large")
        body = pack(dict(name=name, seq=i, bytes=len(data), sha256=sha(data),
                         compressed_sha256=sha(segment), previous=previous))
        suffix = key + "/" + strict_count(i)
        pair(peers, suffix + ".gz", segment)
        pair(peers, suffix + ".json", body)
        previous = sha(body)
        size += len(data)
    check(size, "no_telemetry")
    result = pack(dict(prefix, count=i, bytes=size, head=previous))
    pair(peers, key + "/manifest.json", result)
    put_verify(peers[2], key + "/commit.json", pack(dict(sha256=sha(result))))
    return dict(records=i, manifest_sha256=sha(result))


def archive_health(peers, campaign, cutoff):
    check(type(cutoff) is int and cutoff > 0 and cutoff % 60 == 0
          and cutoff <= int(time.time()) - 120, "cutoff")
    key = "trg/health/v1/" + slug(campaign) + "/" + mon.target() + "/" + str(cutoff)

    def inactive():
        for path in sorted((mon.ROOT / "telemetry").glob("*.json")):
            utc = int(path.stem.removeprefix("extend-"))
            if utc < cutoff * 10**9:
                yield "telemetry/" + path.name, path.read_bytes()
        for path in sorted((mon.ROOT / "metrics").glob("*.jsonl")):
            if int(path.stem) * 60 < cutoff:
                yield "metrics/" + path.name, path.read_bytes()
        for path in sorted((mon.ROOT / "incidents").glob("*.json")):
            body = path.read_bytes()
            if unpack(body)["at_ns"] < cutoff * 10**9:
                yield "incidents/" + path.name, body
    return stage(peers, key, inactive(), dict(campaign=campaign, cutoff_exclusive=cutoff, scope="telemetry"))


def interrupted(peers, campaign):
    ids = mon.active()
    check(ids and ids["campaign"] == campaign, "no_active_attempt")
    reg = Registry(peers, campaign, os.environ["TRG_PLAN_SHA256"])
    old, _, _ = reg.current()
    check(old["phase"] == "stopped" and old["active"] == ids and old["stop"], "stop_required")
    with Attempt(mon.ROOT, ids, peers) as ledger:
        check(not (ledger.root / "manifest.json").exists(), "already_complete")
        check(not any(ledger.root.rglob(".part-*")), "partial_needs_review")
        ledger.flush()
        for i in range(1, ledger.count + 1):
            n = strict_count(i)
            row = (ledger.log / (n + ".json")).read_bytes()
            for peer in peers[:2]:
                data = peer.get(ledger.prefix + "/segments/" + n + ".gz")
                check(row == peer.get(ledger.prefix + "/journal/" + n + ".json")
                      and unpack(row)["sha256"] == sha(data)
                      and unpack(row)["plain_sha256"] == sha(decode(data)), "interrupted_readback")
        desc = pack(dict(ids=ids, complete=False, count=ledger.count, bytes=ledger.total,
                         journal_sha256=ledger.last, stop_head=old["head"]))
        pair(peers, ledger.prefix + "/incomplete-prefix.json", desc)
        put_verify(peers[2], ledger.prefix + "/incomplete-prefix.json", desc)
        check(reg.current()[0] == old, "changed_stop")
        local(ledger.root / "interrupted-prefix.json", desc)
        return dict(complete=False, observed_segments=ledger.count, prefix_sha256=sha(desc))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("op", choices=("health", "interrupted"))
    parser.add_argument("--cutoff-utc-seconds", type=int)
    args = parser.parse_args()
    try:
        mon.environment()
        p = stores("wi")
        name = os.environ["TRG_CAMPAIGN"]
        with mon.lock():
            if args.op == "interrupted":
                answer = interrupted(p, name)
            else:
                check(not mon.in_block() and not mon.state("resize.json"), "busy")
                answer = archive_health(p, name, args.cutoff_utc_seconds)
        print(pack(answer).decode())
    except Exception as exc:
        sys.exit(exc.code if isinstance(exc, Fault) else "preservation_failed")
