"""Cross the eviction response with the last observed decision channel of a P3-renew-v2 wave."""
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit
sys.path.append(str(HERE.parent / 'p3fix'))
import channels


def verify(copies, rank, attempt=1):
    if channels.audit is not audit or not audit.tag(rank, attempt).startswith("d88p3v2/"):
        raise ValueError("wrong reader")
    prefix = audit.tag(rank, attempt)
    def read(which, relative):
        if not relative.startswith(prefix):
            raise ValueError("path")
        return copies[which][relative[len(prefix):]]
    result = channels.summary(read, rank, attempt)
    with (HERE.parent / 'p3.csv').open(encoding="utf-8", newline="") as src:
        table = [x for x in csv.DictReader(src) if x["unit"] == result["unit"]]
    if len(table) != 1 or table[0]["raw_sha256"] != result["raw_sha256"]:
        raise ValueError("wave")
    row = table[0]
    applied = sum(s["n"] for s in result["events"] if s["state"] == "REVOKED" and s["operational"] == "applied")
    if applied != int(row["final_channel_applied"]) or int(row["size"]) != result["size"]:
        raise ValueError("last sample")
    # Reconciliation spans and HTTP transport share the operator's UTC clock.
    # No join across nodes. Require the exact target in the URL AND a unique slot.
    _, _, _, _, _, files, _ = audit._backup(read, rank, attempt, row["result_sha256"])
    last = [x for x in audit.lines(files, "samples.jsonl") if x["kind"] == "channels"][-1]
    transport = audit.lines(files, "transport.jsonl")
    tasks = audit.lines(files, "operator.jsonl")
    from collections import Counter
    counts = Counter()
    for name, items in last['data'].items():
        channel = items['trg31-decision-' + name]['data']
        if channel['operational'] == 'applied':
            continue
        ev, = [e for e in transport if e["method"] == "POST" and "/pods/" + name + "-" in e["path"]
               and e["path"].split("?")[0].endswith("/eviction")]
        slot = int(name.split("-")[-1])
        ended = [x for x in tasks if x["event"] == "trg31_multi_end" and x["slot"] == slot]
        joined = [x for x in ended if x['start_ns'] <= ev['start_ns'] <= ev['headers_ns'] <= x['end_ns']]
        if len(joined) != 1:
            raise ValueError("ambiguous time or slot")
        task = joined[0]
        later = [x for x in tasks if x["event"] == "trg31_multi_dispatch" and x["slot"] == slot
                 and x["start_ns"] > task["end_ns"]]
        counts[(ev["code"], task["result"], task["retry_ns"], bool(later))] += 1
    result["unapplied_at_last_sample"] = [
        dict(http=code, task=task, retry_ns=delay, later_dispatch_observed=later, n=count)
        for (code, task, delay, later), count in sorted(counts.items())]
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rank", type=int)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--attempt", type=int, default=1)
    args = parser.parse_args()
    roots = [(p / audit.tag(args.rank, args.attempt)).resolve() for p in (args.first, args.second)]
    if roots[0] == roots[1]:
        raise ValueError("replicas")
    copies = [{f.name: f.read_bytes() for f in p.iterdir() if f.is_file()} for p in roots]
    print(json.dumps(verify(copies, args.rank, args.attempt), sort_keys=True))
