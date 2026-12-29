# SPDX-License-Identifier: Apache-2.0
"""Redact private Go and timing events, replay with no network or private keys."""
import calendar
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys
import time

BASE = Path(__file__).resolve().parent
RENDER = runpy.run_path(str(BASE / "../control/render.py"))
NS = 10**9


def need(test, why):
    if not test:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stamp(text):
    m = re.fullmatch(r"([0-9T:-]+)(?:\.([0-9]{1,9}))?Z", text)
    need(m, "bad time")
    return (calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")) * NS
            + int((m[2] or "").ljust(9, "0")))


def frozen():
    pins = (BASE / "freeze.sha256").read_bytes()
    for entry in pins.decode().splitlines():
        h, name = entry.split("  ")
        need(sha((BASE / name).read_bytes()) == h, "input changed")
    return sha(pins)


def project(private):
    raw = (private / "control.log").read_bytes()
    lines = raw.decode().splitlines()
    need(lines[0] == frozen() + "  freeze.sha256" and lines[2] == "IDLE 4" and lines[-1] == "OK bridge"
         and "PASS" in lines and any(s.startswith("--- PASS: TestBridge ") for s in lines), "incomplete pilot")
    pins = sha((private / "traffic/pins.json").read_bytes())
    need((private / "bench.log").read_text().strip() == "pins_sha256 " + pins, "traffic pin")
    plan = json.loads((private / "traffic/plan.json").read_bytes())
    out = dict(freeze_sha256=frozen(), control_sha256=sha(raw), pins_sha256=pins,
               run_sha256=sha(plan["run"].encode()), start_ns=plan["start_ns"], events=[])
    need(plan["external"] and plan["mode"] == "switch" and plan["duration_s"] == 110, "plan")
    identities = {}
    versions = set()
    for line in lines:
        if not line.startswith("{"):
            continue
        ev = json.loads(line)
        if "bridge" in ev:
            out["events"].append(ev)
            continue
        need(ev["run"] == plan["run"] and ev["backend"] == "E", "scope")
        keep = ("event", "before", "after")
        if ev["event"] == "anchor_commit":
            side = ev["side"]
            need(side in ("blue", "green") and ev["image"] == RENDER[side.upper()], "digest")
            ids = tuple(ev[i] for i in ("anchor_uid", "assessment_uid", "workload_uid"))
            need(all(ids) and identities.setdefault(side, ids) == ids, "uid")
            rv = ev["anchor_rv"]
            need(rv and rv not in versions, "duplicate revision")
            versions.add(rv)
            keep += ("image", "side", "generation", "signed_payload_hash", "ack", "state",
                     "isolation", "withdrawnAt", "drainUntil")
        else:
            need(ev["event"] == "admission" and ev["op"] == "CREATE", "event")
            keep += ("op", "reason", "allowed")
        out["events"].append({k: ev[k] for k in keep})
    need(len(set(sum(identities.values(), ()))) == 6, "ambiguous identity")
    return out


def bounds(event):
    return dict(lo=event["before"]["MonoLo"], hi=event["after"]["MonoHi"],
                utc_lo=event["before"]["UTC"], utc_hi=event["after"]["UTC"])

def replay(doc):
    need(doc["freeze_sha256"] == frozen(), "freeze")
    for field in ("control_sha256", "pins_sha256", "run_sha256"):
        need(re.fullmatch("[0-9a-f]{64}", doc[field]), "hash")
    start = doc["start_ns"]
    iterator = iter(doc["events"])
    mono = utc = 0
    lo = []
    hi = []

    def step(kind, **values):
        nonlocal mono, utc
        ev = next(iterator)
        need(ev.get("bridge", ev.get("event")) == kind, "stage " + kind)
        for k, v in values.items():
            need(ev[k] == v, k)
        marks = [ev["clock"]] if "clock" in ev else [ev["before"], ev["after"]]
        for c in marks:
            need(mono <= c["MonoLo"] <= c["MonoHi"] and utc <= c["UTC"], "clock order")
            mono, utc = c["MonoHi"], c["UTC"]
            lo.append(utc - mono)
            hi.append(utc - c["MonoLo"])
        return ev

    step("start", run_sha256=doc["run_sha256"], start_ns=start)
    milestones = {}
    leases = []
    commits = {"blue": [], "green": []}
    denied = allowed = 0
    commands = {30: (1, "revoke", "blue"), 33: (2, "switch", "green"), 45: (3, "retire", "green")}
    for s in [-1, *range(0, 29, 4), 30, 33, 34, 39, 43, 45, *range(47, 108, 4), 110]:
        iso = "open" if s < 30 else "drain" if s < 39 else "full"
        expected = "TRUSTED" if iso == "open" else "REVOKED"
        target = start + s * NS
        if s == 39:
            long = step("drained", beats=49)
            need(milestones["switch"] < long["end_ns"] <= target <= mono, "drainage")
            milestones["last_stream"] = long["end_ns"]
        if s not in (33, 45, 110):
            mode = "prepare" if s < 30 else iso
            step("issue", s=s, mode=mode)
            need(s == -1 or target <= mono < target + NS, "issue lag")
            step("published", s=s, mode=mode)
            both = s <= 30 or s == 39
            for side in (("blue", "green") if both else ("green",)):
                state = expected if side == "blue" else "TRUSTED"
                anchor = step("anchor_commit", side=side, image=RENDER[side.upper()], state=state,
                              isolation=iso if side == "blue" else "open", ack=True)
                seq = commits[side]
                need(not seq or anchor["generation"] > seq[-1]["generation"], "generation regression")
                need(re.fullmatch("[0-9a-f]{64}", anchor["signed_payload_hash"]), "proof")
                seq.append(anchor)
                if state == "REVOKED":
                    if iso == "drain":
                        t0 = bounds(anchor)
                        need(stamp(anchor["withdrawnAt"]) == t0["utc_lo"], "start of exception")
                        limit = stamp(anchor["drainUntil"])
                        need(limit - t0["utc_lo"] == 14 * NS, "exception duration")
                    else:
                        full = bounds(anchor)
                        need(stamp(anchor["withdrawnAt"]) == t0["utc_lo"] and
                             limit == stamp(anchor["drainUntil"]) > full["utc_hi"], "exception extended")
                        need(full["lo"] > milestones["last_stream"], "premature full")
                else:
                    need(not anchor["withdrawnAt"] and not anchor["drainUntil"], "trust fields")
            if both:
                for k in ("generation", "signed_payload_hash"):
                    need(commits["blue"][-1][k] == commits["green"][-1][k], "mismatched roles")
        confirmed = step("confirmed", s=s, blue=expected, green="TRUSTED", isolation=iso,
                         a=commits["blue"][-1]["generation"], b=commits["green"][-1]["generation"])
        need(s == -1 or target <= mono, "premature confirmation")
        remain = confirmed["green_expires"] - utc
        need(0 < remain <= 12 * NS and (not leases or leases[-1] > utc), "green lease")
        need((confirmed["green_expires"]-12*NS)//1000 == confirmed["b"], "lease binding")
        leases.append(confirmed["green_expires"])
        if s == 30:
            need(t0["hi"] <= mono, "premature readback")
            milestones["readback"] = mono
        if s in (-1, 30, 33, 39, 45, 110):
            for side in ("blue", "green"):
                positive = side == "green" or iso == "open"
                step("admission", op="CREATE", allowed=positive, reason="" if positive else "authorization")
                step("guard", s=s, side=side, allowed=positive)
                if positive:
                    allowed += 1
                else:
                    denied += 1
            if s == -1:
                need(mono < start, "late reference")
        if s in commands:
            n, action, pool = commands[s]
            step("intent", s=s, seq=n, action=action)
            intent = mono
            receipt = step("ack", s=s, seq=n, action=action, pool=pool)
            at = receipt["at_ns"]
            need(target <= intent <= at < target + NS and at <= mono, "ack lag")
            milestones[action] = at
    step("closed", nodes=0, pods=0)
    need(next(iterator, None) is None, "trailing events")
    return dict(t0=t0, full=full, markers=milestones, guards=dict(allowed=allowed, denied=denied),
                publications={k: len(v) for k, v in commits.items()},
                max_offset_span_ns=max(hi)-min(lo), max_utc_bracket_ns=max(b-a for a, b in zip(lo, hi)))



def correlate(doc):
    import csv
    from collections import Counter
    with (BASE / "https/results/requests.csv").open(newline="") as src:
        rows = list(csv.DictReader(src))
    start = doc["start_ns"]
    marks = doc["markers"]
    t0 = doc["t0"]
    relative = lambda value: [value - t0["hi"], value - t0["lo"]]
    short = [r for r in rows if r["id"].startswith("M")]
    long = [r for r in rows if r["id"] == "L000"]
    need(len(short) == 440 and len(long) == 1, "traffic plan")
    stream = long[0]
    need(stream["pool"] == "blue" and stream["ok"] == "True" and
         int(stream["end_ns"]) + start == marks["last_stream"] and
         int(stream["route_ns"]) + start < t0["lo"], "long link")
    counts = {}
    for key, limit in (("t0_hi", t0["hi"]), ("readback", marks["readback"]),
                       ("revoke", marks["revoke"]), ("switch", marks["switch"]),
                       ("full_hi", doc["full"]["hi"])):
        blue = [r for r in short if r["pool"] == "blue" and int(r["wire_ns"]) + start > limit]
        counts[key] = dict(n=len(blue), methods=dict(Counter(r["method"] for r in blue)),
                           clients=dict(Counter(r["client"] for r in blue)),
                           successes=sum(r["ok"] == "True" for r in blue),
                           ids=[r["id"] for r in blue])
    by_start = [r for r in short if t0["lo"] <= start + int(r["wire_ns"]) <= t0["hi"]]
    first = start + min(int(r["end_ns"]) for r in short if r["pool"] == "green" and r["ok"] == "True")
    return dict(after_t0_ns={**{k: relative(v) for k, v in marks.items()},
                             "first_green_success": relative(first),
                             "full": [doc["full"]["lo"]-t0["hi"], doc["full"]["hi"]-t0["lo"]]},
                blue_sent_after=counts, starts_inside_t0=[r["id"] for r in by_start])

def main():
    if len(sys.argv) == 3:
        doc = project(Path(sys.argv[1]))
        doc.update(replay(doc))
        with Path(sys.argv[2]).open("x") as f:
            print(json.dumps(doc, sort_keys=True, indent=2), file=f)
    elif len(sys.argv) == 1:
        doc = json.loads((BASE / "control.json").read_bytes())
        q = json.loads((BASE / "https/quality.json").read_bytes())
        for k in ("start_ns", "pins_sha256", "run_sha256"):
            need(q[k] == doc[k], "join " + k)
        need({k: doc["markers"][k] for k in ("revoke", "switch", "retire")} == q["commands"], "commands")
    else:
        sys.exit("join.py [PRIVATE_DIR NEW_JSON]")
    result = replay(doc)
    need(all(doc[k] == v for k, v in result.items()), "replay")
    if len(sys.argv) == 1:
        result["traffic"] = correlate(doc)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
