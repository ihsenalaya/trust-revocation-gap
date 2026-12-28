"""Reconstruct local P5 arms from the signed source, status, counter and request journals."""
import argparse
import base64
import gzip
import hashlib
from collections import Counter
import json
from pathlib import Path
from statistics import median
from types import SimpleNamespace
import sys

if __package__:
    from . import p5, p5_live as live, p5_source
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from src import p5, p5_live as live, p5_source

BASE = Path(__file__).resolve().parents[1]
require = p5.require


def read(path):
    require(path.resolve() == path and BASE in path.parents, "unexpected link")
    if path.name == "p5.jsonl":
        zipped = path.with_suffix(".jsonl.gz")
        proof = path.with_suffix(".jsonl.sha256")
        require(zipped.resolve() == zipped and proof.resolve() == proof, "linked journal")
        if zipped.exists() or proof.exists():
            require(not path.exists(), "ambiguous journal")
            with gzip.open(zipped, "rb") as f:
                data = f.read()
            require(hashlib.sha256(data).hexdigest()+"  p5.jsonl" == proof.read_text().strip(),
                    "uncompressed SHA-256 mismatch")
            return [json.loads(x) for x in data.splitlines()]
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


def check_stream(rows):
    require(len({x["event_id"] for x in rows}) == len(rows) and rows, "duplicate or empty stream")
    for i, x in enumerate(rows, 1):
        require(x["seq"] == i and x["start"]["mono_ns"] <= x["end"]["mono_ns"]
                and x["campaign"] == live.CAMPAIGN and x["target"] == "kind-wsl"
                and x["returncode"] == 0 and x["status"] == "OK", "broken stream")


def verify_source(folder, arm, access):
    public_path = folder / "source/public.raw"
    require(public_path.resolve() == public_path, "linked key")
    arm.public = base64.b64encode(public_path.read_bytes()).decode()
    expected = {}
    for rec in read(folder / "source/evidence_log.jsonl"):
        statement = rec["statement"]
        ref = statement["subject"]
        version = statement["version"]
        require(ref in arm.images and (ref, version) not in expected, "unexpected issuance")
        arm.verify(rec, ref, "trusted" if version == 1 else "revoked")
        expected[ref, version] = rec["payload_sha256"]
    require(len(expected) == (12 if arm.calibration else 24), "issuance count")
    for r in access:
        require(r["attempt"] == arm.attempt and r["host"] == arm.meta["host"]
                and (r["method"], r["route"]) in {("GET", "get"), ("POST", "revoke")}
                and r["http_code"] == 200, "source attribution")
        rec = r["record"]
        arm.verify(rec, r["subject"], rec["statement"]["status"])
        require(expected[r["subject"], rec["statement"]["version"]] == rec["payload_sha256"],
                "source mismatch")


def audit(folder, rows, access, arm, result):
    seq = read(BASE / "logs" / (arm.attempt + "-transport.jsonl"))
    require(len({x["sequence"] for x in seq}) == len(seq), "duplicate transport id")
    events = []
    for obs in result["events"]:
        slot = obs["slot"]
        published = [x for x in access if x["route"] == "revoke"
                     and x["subject"] == obs["artifact_ref"]]
        require(len(published) == 1, "missing or repeated revocation")
        doc = published[0]["record"]
        t0 = live.utc_ns(doc["statement"]["issued_at"])
        commit = live.utc_ns(doc["server_committed_at"])
        require(t0 <= commit and published[0]["start"]["utc_ns"] - 1000 <= t0
                and published[0]["end"]["utc_ns"] >= commit, "source order")
        gets = [x for x in access if x["route"] == "get" and x["subject"] == obs["artifact_ref"]
                and x["record"]["statement"]["version"] == 2]
        puts = []
        bounds = obs["state_bounds_s"]
        tl, th = [(published[0][k]["mono_ns"] - arm.begin["end"]["mono_ns"])/1e9
                  for k in ("start", "end")]
        planned = next(e["offset_ms"]/1000 for e in arm.events if e["slot"] == slot)
        if "t0_bounds_s" in obs:
            require(obs["t0_bounds_s"] == [tl, th], "monotonic source time mismatch")
        if bounds:
            require(gets, "transition without a fresh read")
            route = arm.atapath + "/p5-" + slot + "/status"
            first = min(x["start"]["utc_ns"] for x in gets)
            api_upper = next(s["end"]["utc_ns"] for s in arm.samples
                             if any(o[0]==slot and o[5]=="REVOKED" for o in s["result"]))
            puts = [x for x in seq if x["method"] == "PUT" and x["path"] == route
                    and x["code"] == 200 and not x["failed"] and x["start_ns"] >= max(t0, first)
                    and x["start_ns"] <= api_upper]
        events.append(dict(slot=slot, class_name=p5.SLOTS[slot], t0_ns=t0,
                           publication_s=(commit-t0)/1e9,
                           api_bounds_s=[max(0, bounds[0]-th), bounds[1]-tl] if bounds else None,
                           put_wall_clock_s=[(puts[0][k]-t0)/1e9 for k in ("start_ns","headers_ns")]
                                        if len(puts)==1 else None,
                           put_matches=len(puts), displacement_s=[tl-planned,th-planned]))
    times = [r["start"]["mono_ns"] for r in arm.samples]
    gaps = [(b-a)/1e9 for a,b in zip(times,times[1:])]
    offsets = [r["start"]["utc_ns"]-r["start"]["mono_ns"] for r in rows]
    by_class={}
    for c in p5.DIV:
        matches = [e for e in events if e["class_name"] == c]
        intervals = [e["api_bounds_s"] for e in matches if e["api_bounds_s"] is not None]
        tau = int(p5.settings(arm.pair["budget_cpm"], arm.strategy, c)["stalenessBudget"][:-1])
        successful = [times for s,times in result["checks"].items() if p5.SLOTS[s] == c]
        distances = [b-a for times in successful for a,b in zip(times,times[1:])]
        n = len([req for req in result["requests"] if p5.SLOTS[req["slot"]] == c])
        by_class[c] = dict(events=len(matches), detected=len(intervals), requests=n,
                          share=n/len(result["requests"]) if result["requests"] else None,
                          median_bounds_s=[median(b[j] for b in intervals) for j in (0,1)]
                                          if intervals else None,
                          intervals=p5.distribution(distances), tau_s=tau,
                          over_tau=sum(g>tau for g in distances), over_20=sum(g>20 for g in distances),
                          max_gap_s=max(distances, default=None),
                          checks_missing_right=sum(t[-1]<result["duration_s"] for t in successful))
    return dict(attempt_id=arm.attempt, pair_id=arm.pair["pair_id"], strategy=arm.strategy,
                supplementary=result["supplementary"], accounting=result["accounting"],
                pilot=arm.pilot, calibration=arm.calibration, budget_cpm=arm.pair["budget_cpm"],
                verified=True, source_cpm=result["source_cpm"], duration_s=result["duration_s"],
                calls=result["calls_end"]-result["calls_start"], requests=len(result["requests"]),
                delta_calls_minus_requests=result["delta_calls_minus_requests"],
                events=events, by_class=by_class, assessment_gaps_s=p5.distribution(gaps),
                max_gap_s=max(gaps), clock_offset_span_s=(max(offsets)-min(offsets))/1e9,
                status_http_errors=sum(x["code"]>=400 or x["failed"] for x in seq))


def replay(attempt):
    p5_source.checked_id(attempt)
    roots = [BASE / d / attempt for d in ("pilots", "raw") if (BASE / d / attempt).is_dir()]
    require(len(roots)==1, "ambiguous attempt")
    folder=roots[0]
    rows = read(folder / "p5.jsonl")
    access = read(folder / "source/access.jsonl")
    check_stream(rows)
    check_stream(access)
    first = rows[0]
    require(rows[-1]["name"] == "finished" and all(x["attempt_id"]==attempt for x in rows),
            "incomplete arm")
    def select(name):
        return [r for r in rows if r["name"]==name]
    [d]=select("plan")
    plan=d["result"]
    accelerated=first["pair_id"].startswith("p5v3-")
    [pair]=[x for x in p5.plan(accelerated=accelerated) if x["pair_id"]==first["pair_id"]]
    arm=live.Arm(folder, None, attempt=attempt, images=[plan["refs"][s] for s in p5.SLOTS],
                 pair=pair, **{k:first[k] for k in ("campaign","namespace","strategy","pilot","calibration")})
    arm.meta.update(host=first["host"],clock_resolution_s=first["clock_resolution_s"])
    require(plan["events"] == arm.events and plan["duration_s"] == arm.duration,
            "schedule altered")
    require(len(set(arm.images))==12 and len(select("create-ArtifactTrustAssessment"))==12,
            "incomplete initial population")
    verify_source(folder, arm, access)
    arm.srv=SimpleNamespace(journal=SimpleNamespace(records=access))
    arm.begin,arm.end=select("metrics")
    for m in (arm.begin, arm.end):
        parsed=live.metrics("\n".join(m["result"]["lines"]),arm.strategy)
        require(all(m["result"][key]==v for key,v in parsed.items()),"counter tamper")
    require(all("operator_identity" in x["result"] for x in (arm.begin,arm.end)), "identity missing")
    identities = [x for x in read(BASE/"logs/identities.jsonl") if x["attempt"]==attempt]
    require([x["position"] for x in identities]==["start","end"], "operator lifetime missing")
    observed = {m["result"].get("operator_identity") for m in (arm.begin,arm.end)}
    require(len(observed)==1 and None not in observed and
            observed == {x["identity"] for x in identities} and
            identities[0]["mono_ns"] <= arm.begin["start"]["mono_ns"] and
            arm.end["end"]["mono_ns"] <= identities[1]["mono_ns"],
            "mismatch between live process and metric identity")
    samples=select("assessments")
    before=[s for s in samples if s["seq"]<arm.begin["seq"]][-1]
    require(len(before["result"]) == 12 and all(o[5]=="TRUSTED" and o[7] for o in before["result"]),
            "untrusted initial population")
    initial_uids={o[0]:o[1] for o in before["result"]}
    require(initial_uids.keys()==p5.SLOTS.keys() and len(set(initial_uids.values()))==12,
            "incomplete initial assessments")
    arm.samples=[s for s in samples if s["seq"]>=before["seq"]]
    for s in arm.samples:
        require(len(s["result"])==12 and {o[0]:o[1] for o in s["result"]}==initial_uids,
                "changed assessment population")
    by_id={x["result"]["event"]["event_id"]:x for x in select("revoke")}
    require(len(by_id)==len(arm.events)==len(select("revoke")), "revocation count")
    arm.revocations=[by_id[e["event_id"]] for e in arm.events]
    result=arm.reduce()
    [snapshot]=select("accounting")
    require(result["accounting"]==snapshot["result"], "counter reconciliation drift")
    [saved]=read(folder / "p5-arm.jsonl")
    require(result == saved, "arm reconstruction mismatch")
    return result,audit(folder,rows,access,arm,result)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attempts",nargs="+",help="attempt IDs in execution order")
    args=parser.parse_args()
    pairs = [replay(x) for x in args.attempts]
    result=dict(audits=[v for _,v in pairs], main={},
                supplementary=[r for r,_ in pairs if r["supplementary"]])
    for accelerated in (False, True):
        rows=[r for r,_ in pairs if not r["pilot"] and not r["calibration"] and not r["supplementary"]
              and r["pair_id"].startswith("p5v3-")==accelerated]
        if rows:
            result["main"]["v3" if accelerated else "v1"]=p5.analyze(rows,accelerated=accelerated)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__=="__main__":
    main()
