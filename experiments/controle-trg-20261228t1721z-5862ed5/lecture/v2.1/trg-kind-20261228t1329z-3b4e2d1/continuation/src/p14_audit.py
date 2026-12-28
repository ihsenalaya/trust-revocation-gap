"""Deuxième lecture de chronologies à partir des événements seuls, sans le code de collecte."""
import argparse
from collections import defaultdict
from datetime import datetime
import gzip
import hashlib
import json
from pathlib import Path
import re

BASE = Path(__file__).resolve().parents[1]


def verify(test, message):
    if not test:
        raise ValueError(message)


def utc(s):
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return int(d.timestamp()) * 1_000_000_000 + d.microsecond * 1000


def data(path):
    verify(path.resolve(strict=True) == path and BASE in path.parents, "untrusted file")
    return path.read_bytes()


def audit(attempt, pilot=False):
    verify(re.fullmatch("[a-z0-9][a-z0-9-]+", attempt), "invalid attempt")
    directory = BASE / ("pilots" if pilot else "raw") / attempt
    raw = directory / "raw.jsonl"
    if raw.exists():
        blob = data(raw)
    else:
        blob = gzip.decompress(data(directory / "raw.jsonl.gz"))
        verify(hashlib.sha256(blob).hexdigest() == data(directory / "raw.jsonl.sha256").decode().split()[0],
               "sha256 mismatch")
    rows = [json.loads(v) for v in blob.splitlines()]
    verify(len({r["event"] for r in rows}) == len(rows) and all(r["attempt"] == attempt for r in rows),
           "duplicate event or wrong attempt")
    events = {r["event"]: r for r in rows}
    by_kind = defaultdict(list)
    for r in rows:
        by_kind[r["probe"]].append(r)
    source = [json.loads(v) for v in data(directory / "source/access.jsonl").splitlines()]
    record = next(e["record"] for e in source if e["route"] == "revoke")
    t0 = [utc(record["statement"]["issued_at"]), utc(record["server_committed_at"]) + 999]
    delivered = next(e for e in source if e["route"] == "get" and not e.get("observer_probe")
                     and e["status"] == "OK" and e["record"]["statement"]["version"] == 2)
    ata = by_kind["ata"]
    i = next(i for i, r in enumerate(ata) if r["result"]["trust"] == "REVOKED")
    state = [max(ata[i-1]["start_utc_ns"], delivered["start"]["utc_ns"], t0[0]), ata[i]["end_utc_ns"]]
    verify(state[0] <= state[1], "reversed observation bounds")
    arm, = by_kind["armed"]
    keyset = {(r["uid"], r["cid"]) for r in arm["baseline"]}
    verify(len(keyset) == 2 and all(r["ready"] and not r["deleting"] for r in arm["baseline"]), "baseline")
    windows = {}
    replacements = set()
    for channel, event in arm["arm_events"].items():
        probe, host = channel.split("/", 1)
        stream = [r for r in by_kind[probe] if r["host"] == host and r["seq"] >= events[event]["seq"]]
        active = []
        last_positive = None
        for r in stream:
            valid = (r["error"] is None and r["rc"] == 0 and r["state"] in ("ABSENT", "PRESENT")
                     and 0 <= r["end_ns"] - r["start_ns"] <= 750_000_000)
            if not valid:
                active = []
                continue
            observed = {(c["uid"], c["cid"]) for c in r["items"] if c["running"]}
            if observed:
                replacements.update(observed - keyset)
                last_positive = r
                active = []
                continue
            if active and r["end_ns"] > active[-1]["end_ns"] + 750_000_000:
                active = []
            active.append(r)
            if not windows.get(channel) and r["start_ns"] >= active[0]["end_ns"] + 1_000_000_000:
                windows[channel] = dict(previous_presence=last_positive["event"] if last_positive else None,
                    first=active[0]["event"], confirmation=r["event"])
    verify(len(windows) == len(arm["arm_events"]), "missing endpoint")
    # Seulement à cette étape, confronter les résultats aux fichiers dérivés.
    saved = json.loads(data(directory / "summary.json"))
    verify(saved["timing_ns"]["t0"] == t0 and saved["timing_ns"]["state_outer_interval"] == state, "time mismatch")
    for chan, values in windows.items():
        verify(saved["observers"]["stats"][chan]["events"] == values, "event mismatch in " + chan)
    verify(set(saved["observers"]["replacement_cids"]) == {cid for _, cid in replacements}, "replacement mismatch")
    return dict(attempt=attempt, raw_sha256=hashlib.sha256(blob).hexdigest(), n=len(rows), t0_ns=t0,
                state_outer_ns=state, source_v2_event=delivered["event_id"], windows=windows,
                new_containers=sorted(replacements), valid=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("attempts", nargs="+")
    cli.add_argument("--pilot", action="store_true")
    args = cli.parse_args()
    for item in args.attempts:
        print(json.dumps(audit(item, args.pilot)))

