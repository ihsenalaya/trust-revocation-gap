# SPDX-License-Identifier: Apache-2.0
"""Redact a completed local test and check its event order. No API credentials."""
import collections
import hashlib
import json
from pathlib import Path
import runpy
import sys

render = runpy.run_path(str(Path(__file__).with_name("render.py")))


def need(ok):
    if not ok:
        raise ValueError("unverified local sequence")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    lines = path.read_text().splitlines()
    need(lines[-1] == "OK envtest" and "PASS" in lines and
         "BG_OK faults=409,429,503 source=controlled nodes=0 pods=0 no_network_effect_claim" in lines)
    ids = {}
    out = []
    for line in lines:
        if line.startswith("BG_CHECKPOINT "):
            _, name, *fields = line.split()
            f = dict(i.split("=") for i in fields)
            out.append(dict(event="checkpoint", phase=name, generation=int(f["generation"]),
                            utc_ns=int(f["utc_ns"]), blue=f["blue"], green=f["green"], isolation=f["isolation"]))
        if line.startswith("{"):
            x = json.loads(line)
            need(x["run"] == "test" and x["backend"] == "E")
            event = x["event"]
            if event == "anchor_commit":
                side = x["side"]
                need(side in ("blue", "green") and x["image"] == render[side.upper()])
                ident = tuple(x[i] for i in ("anchor_uid", "assessment_uid", "workload_uid"))
                need(all(ident) and ids.setdefault(side, ident) == ident)
                keep = ("side", "ack", "state", "generation", "isolation", "withdrawnAt",
                        "drainUntil", "signed_payload_hash")
            else:
                need(event == "admission" and x["op"] == "CREATE")
                keep = ("allowed", "reason")
            out.append({k: x[k] for k in ("event", "before", "after") + keep})
    need(len(set(sum(ids.values(), ()))) == 6)
    return dict(test="TestLoopbackBG", scope="loopback-E", sha256_log=digest(path),
                sha256_start=digest(path.with_name("start.sha256")), events=out)


def replay(doc):
    rows = doc["events"]
    checkpoints = [x for x in rows if x["event"] == "checkpoint"]
    need([x["phase"] for x in checkpoints] == ["initial", "withdrawn", "repeat", "full", "restart"])
    need([x["blue"] for x in checkpoints] == ["TRUSTED"] + ["REVOKED"] * 4)
    need([x["isolation"] for x in checkpoints] == ["open", "drain", "drain", "full", "full"])
    need(all(x["green"] == "TRUSTED" for x in checkpoints))
    previous = mono = 0
    last = {}
    denial = collections.Counter()
    failed = []
    accepted = []
    allowed = 0
    for x in rows:
        kind = x["event"]
        if kind == "checkpoint":
            need(x["utc_ns"] >= previous and last["blue"] == x["generation"])
            previous = x["utc_ns"]
            continue
        a, b = x["before"], x["after"]
        need(previous <= a["UTC"] <= b["UTC"])
        need(mono <= a["MonoLo"] <= a["MonoHi"] <= b["MonoLo"] <= b["MonoHi"])
        previous, mono = b["UTC"], b["MonoHi"]
        if kind == "admission":
            need(x["allowed"] == (x["reason"] == ""))
            allowed += int(x["allowed"])
            if not x["allowed"]:
                denial[x["reason"]] += 1
            continue
        need(kind == "anchor_commit")
        side = x["side"]
        if not x["ack"]:
            failed.append(x)
            continue
        need(x["generation"] > last.get(side, 0))
        last[side] = x["generation"]
        if side == "blue":
            accepted.append(x)
        else:
            need(side == "green" and x["state"] == "TRUSTED")
    need([x["isolation"] for x in accepted] == ["open", "drain", "full"])
    _, drain, full = accepted
    need(drain["state"] == full["state"] == "REVOKED")
    need(drain["withdrawnAt"] == full["withdrawnAt"] and drain["drainUntil"] == full["drainUntil"])
    need(len(failed) == 3 and all(x["side"] == "blue" and x["state"] == "REVOKED" and
                                  x["generation"] == drain["generation"] for x in failed))
    need(allowed == 4 and denial == {"authorization": 7, "spec": 3, "lookup": 1})
    return dict(admitted=allowed, denied=dict(denial), fault_injections=len(failed),
                withdrawal_utc_ns=[drain[k]["UTC"] for k in ("before", "after")])


if __name__ == "__main__":
    if len(sys.argv) == 2:
        obj = json.loads(Path(sys.argv[1]).read_text())
        result = replay(obj)
        need(result == obj["result"])
        print(json.dumps(result, sort_keys=True))
    elif len(sys.argv) == 3:
        obj = read(Path(sys.argv[1]))
        obj["result"] = replay(obj)
        with Path(sys.argv[2]).open("x") as f:
            print(json.dumps(obj, indent=2, sort_keys=True), file=f)
    else:
        sys.exit("audit.py ENVTEST-CONSOLE.LOG NEW.JSON | audit.py NEW.JSON")
