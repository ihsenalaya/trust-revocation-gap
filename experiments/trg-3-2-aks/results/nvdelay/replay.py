"""Replay the private HTTP04 qualification and decompose the logged PATCH intent."""
import argparse
import base64
import csv
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "neuvector/live"))
from pair import A, EPS, L, check, decode, lines, replay, sha


def series(files, raw_pin, op):
    prefix = "bridge-" + op + "/"
    load = lambda path: decode(files[prefix + path + ".json"])
    log = [r["event"] for r in lines(files[prefix + "relay.jsonl"])]
    seen = log[-1]
    expected = ["read", "read", "config", op, "read", "read", "config"]
    check(len(log) == 15 and seen["kind"] == "observed" and seen["action"] == op and
          [r["operation"] for r in log[:-1:2]] == expected, "sequence")
    events = (decode(x) for x in files["control.log"].splitlines() if x.startswith(b"{"))
    event, commit = [r for r in events if r.get("generation") == seen["generation"]]
    state = "REVOKED" if op == "withdraw" else "TRUSTED"
    check(event["event"] == "trg31_decision" and event["state"] == state and
          commit["event"] == "trg32_journal_commit", "decision")
    ref = decode(files["action-" + op + ".json"])
    doc = load("input")
    task = doc["task"]
    cfg = doc["config"]
    check(doc == decode(files["task-" + op + ".json"]) and doc["trg_linked"] is False
          and doc["op"] == op and ref["Data"] == commit["data"], "task")
    t0 = event["utc_ns"]
    entry, end = seen["start"]["utc"], seen["end"]["utc"]
    first, config = log[0]["at"]["utc"], log[5]["end"]["utc"]
    intent, response = log[6]["at"]["utc"], log[7]["end"]["utc"]
    readback = log[13]["end"]["utc"]
    marks = [t0, commit["post"][1], entry, first, config, intent, response, readback, end]
    check(marks == sorted(marks), "ordering")
    out = dict(action=op, raw_sha256=raw_pin, decision_to_commit_ns=marks[1]-t0,
               commit_to_adapter_ns=entry-marks[1], snapshot1_ns=first-entry,
               nv_lookup_ns=config-first, snapshot2_ns=intent-config,
               decision_to_patch_intent_ns=intent-t0, patch_request_ns=response-intent,
               nv_readback_ns=readback-response, snapshot3_ns=end-readback,
               decision_to_observed_ns=end-t0)
    # The five middle GETs overlap. Wall span in the caller, never the sum of durations.
    for j, (left, right) in enumerate(((entry, first), (config, intent), (readback, end)), 1):
        ids = range(7*j-6, 7*j+1)
        a, ata, dep, rs, pod, anchor, b = [load("read-%d" % i) for i in ids]
        for x in (a, b):
            check(x["metadata"]["uid"] == ref["UID"] == cfg["JournalUID"] and
                  x["metadata"]["resourceVersion"] == ref["RV"] == ref["Again"] and
                  x["data"] == ref["Data"], "journal")
        check(anchor["metadata"]["uid"] == ref["AnchorUID"] and
              anchor["data"]["record"] == ref["Anchor"] == ref["Data"]["record"], "anchor")
        proof = dict(a["data"], journal_uid=ref["UID"], journal_rv=ref["RV"],
                     anchor=ref["Anchor"], anchor_rv=anchor["metadata"]["resourceVersion"],
                     payload_b64=task["payload_b64"], source_signature=task["source_signature"])
        record = A.verify_record(cfg, proof, op, right)
        A.verify_lineage(pod, dict(assessment=ata, deployment=dep, replicaset=rs), cfg, record)
        cid = A.identity(pod, cfg, task["uid"], doc["run"], doc["node"])
        check(sha(cid.encode()) == seen["app_sha256"], "container")
        times = [load("time-%d" % i) for i in ids]
        spans = [(1000*x["begin_us"], 1000*x["end_us"]) for x in times]
        check(all(left-EPS <= lo <= hi <= right+EPS for lo, hi in spans), "outside_snapshot")
        middle = spans[1:6]
        lo = min(x for x, _ in middle)
        hi = max(y for _, y in middle)
        check(spans[0][1] <= lo and hi <= spans[-1][0] and
              max(x for x, _ in middle) < min(y for _, y in middle), "parallel")
        out["k%d_journal1_ns" % j] = spans[0][1] - spans[0][0]
        out["k%d_parallel5_ns" % j] = hi - lo
        out["k%d_journal2_ns" % j] = spans[-1][1] - spans[-1][0]
    return out


def render(arms, aks):
    result = replay(dict(arms=arms), aks)
    trg, nv = result["arms"]
    reference = HERE.parent / "nvhttp/qualification-01.csv"
    check(result["phase"] == "qualification" and not result["count_towards_pairs"] and
          [trg["arm"], nv["arm"]] == ["TRG32", "NeuVector"] and
          sha(reference.read_bytes()) == reference.with_suffix(".csv.sha256").read_text().split()[0],
          "reference")
    rows = list(csv.DictReader(io.StringIO(reference.read_text(encoding="utf-8"))))
    check([x["raw_sha256"] for x in rows] == [x["sha256"] for x in arms], "wrong_archives")
    doc = arms[1]
    files = L.archive(base64.b64decode(doc["left"], validate=True), doc["sha256"], doc["run"])
    table = [series(files, doc["sha256"], op) for op in ("withdraw", "restore")]
    for k, field in (("nv_dispatch_ns", "decision_to_patch_intent_ns"),
                     ("nv_observed_ns", "decision_to_observed_ns")):
        check(table[0][field] == nv[k] == int(rows[1][k]), "published_delay")
    output = io.StringIO()
    writer = csv.DictWriter(output, list(table[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(table)
    return output.getvalue().encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aks", type=Path, required=True)
    parser.add_argument("arms", type=Path, nargs=2)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        data = render([decode(x.read_bytes()) for x in args.arms], args.aks)
        if args.check:
            path = HERE / "qualification-01-delay.csv"
            check(path.read_bytes() == data and path.with_suffix(".csv.sha256").read_bytes() ==
                  (sha(data) + "  " + path.name + "\n").encode(), "public_export")
        else:
            sys.stdout.buffer.write(data)
    except Exception as exc:
        print("Rejeu refusé — " + type(exc).__name__, file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
