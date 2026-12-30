"""Additional timing endpoint. No change to the original 60 s API criterion."""
def timing(reader, left, right, unit, attempt=1):
    out = reader.verify(left, right, unit, attempt)
    if not out["scientific_replay"] or not out["verified_backup"]:
        raise ValueError("unverified")
    rank = out["rank"]
    prefix = reader.tag(rank, attempt)
    def read(index, path):
        if not path.startswith(prefix):
            raise ValueError("prefix")
        return (left, right)[index][path[len(prefix):]]
    files = reader._backup(read, rank, attempt, out["result_sha256"])[5]
    rows = reader.lines(files, "samples.jsonl")
    last = [x for x in rows if x["kind"] == "channels"][-1]
    starts = [x for x in rows if x["kind"] == "revoke"]
    origin = {x["data"]["name"]: reader.utc(x["data"]["signed"]["statement"]["issued_at"]) for x in starts}
    if not len(starts) == len(origin) == out["size"] or set(origin) != set(last["data"]):
        raise ValueError("target set")
    # The entire GET sequence is bracketed. No invented per-GET instant.
    begin, end = last["start"][1], last["end"][1]
    if min(origin.values()) > begin or begin > end:
        raise ValueError("clock order")
    applied = set()
    for name, pair in last["data"].items():
        state = pair["trg31-decision-"+name]["data"]
        if state["state"] == "REVOKED" and state["operational"] == "applied":
            applied.add(name)
    if len(applied) != out["final_channel_applied"]:
        raise ValueError("channel disagreement")
    upper = end - min(origin.values())
    margin = 5_000_000
    confirmed = sum(end - origin[n] + margin <= 60_000_000_000 for n in applied)
    met = (out["convergence_complete"] and upper + margin <= 60_000_000_000
           and confirmed == out["size"] and out["convergence_ns"] + margin <= 60_000_000_000)
    out.update(channel_read_start_ns=begin-min(origin.values()),channel_read_end_ns=upper,
               clock_allowance_ns=margin,channel_confirmed_by_60=confirmed,
               both_by_60_proven=met,transport_requests=len(reader.lines(files,"transport.jsonl")))
    return out
