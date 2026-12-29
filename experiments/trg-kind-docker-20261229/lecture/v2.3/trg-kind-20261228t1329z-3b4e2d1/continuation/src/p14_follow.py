"""Suivi borné P1/P4. Aucun calcul de durée entre deux horloges monotones."""
from __future__ import annotations

import statistics
from . import p14 as p

EXTRA_S = 10
LIMIT_S = 30
BEFORE_REFERENCE_S = 90


def contract(long):
    return dict(original_s=60 if long else 1, extra_s=EXTRA_S, limit_after_original_s=LIMIT_S,
                before_reference_s=BEFORE_REFERENCE_S, cadence_ns=p.INTERVAL,
                max_gap_ns=p.GAP, stable_ns=p.SECOND, version=2)


def witnesses(records, nodes):
    p.require(len(records) == len(nodes) == 2 and {r["host"] for r in records} == set(nodes),
              "missing_node_witness")
    out = {}
    for r in records:
        points = r["points"]
        p.require(r["role"] == "technical" and r["probe"] == "witness" and r["pid"] > 0
                  and r["state"] == "ABSENT" and r["rc"] == 0 and not r["error"] and not r["items"]
                  and r["requested_ns"] == p.SECOND and len(points) >= 3
                  and r["start_ns"] <= r["launch_ns"] <= r["started_ns"] <= points[0]["start_ns"]
                  and points[-1]["end_ns"] <= r["wait_ns"] <= r["end_ns"]
                  and points[-1]["state"] in ("Z", "X") and int(r["start_ticks"]) > 0,
                  "bad_node_witness")
        previous = r["started_ns"]
        for i, v in enumerate(points):
            p.require(v["start_ticks"] == r["start_ticks"] and previous <= v["start_ns"] <= v["end_ns"]
                      and v["end_ns"] - previous <= p.GAP
                      and (i == len(points) - 1 or v["state"] in ("R", "S", "D", "I")),
                      "bad_witness_sequence")
            previous = v["end_ns"]
        lower = max(0, points[-2]["start_ns"] - r["started_ns"])
        upper = points[-1]["end_ns"] - r["launch_ns"]
        p.require(p.SECOND - p.GAP <= lower <= p.SECOND + p.INTERVAL
                  and p.SECOND <= upper <= p.SECOND + p.GAP, "bad_witness_duration")
        out[r["host"]] = dict(event=r["event"], pid=r["pid"], start_ticks=r["start_ticks"],
                              observed_lifetime_ns=[lower, upper], points=len(points), role="technical")
    return out


def _valid(row):
    return (row["state"] in ("PRESENT", "ABSENT") and row["rc"] == 0 and row["error"] is None
            and 0 <= row["end_ns"] - row["start_ns"] <= p.GAP
            and row["start_utc_ns"] <= row["end_utc_ns"]
            and isinstance(row.get("items"), list)
            and (row["state"] == "PRESENT") == any(c["running"] for c in row["items"]))


def _point(row, clocks):
    if not row:
        return None
    if row["start_utc_ns"] > row["end_utc_ns"]:
        return dict(event=row["event"], state="UNKNOWN", bounds_ns=None, active=None)
    bounds = p.utc_bounds(row, clocks)
    p.require(bounds, "unbounded_clock")
    valid = _valid(row)
    return dict(event=row["event"], state=row["state"] if valid else "UNKNOWN", bounds_ns=bounds,
                active=[[c["uid"], c.get("cid")] for c in row["items"] if c["running"]] if valid else None)


def _streams(streams):
    workers = {h for k,h in streams if k == "linux"}
    p.require(len(streams) == 5 and len(workers) == 2 and workers == {h for k,h in streams if k == "cri"}
              and sum(k == "api" for k,h in streams) == 1 and all(streams.values()), "five_streams_required")
    return {"/".join(k): rows for k,rows in streams.items()}


def _run(samples, binds):
    """Les lectures de liaison sont des présences et jamais des absences."""
    previous = first = confirmation = last_positive = None
    gaps, invalid, returns, periods = [], [], [], []
    host, probe = samples[0]["host"], samples[0]["probe"]
    relevant = sorted((r for r in binds if probe == "linux" and r["host"] == host), key=lambda r:r["end_ns"])
    for row in samples:
        p.require(row["interval_ns"] == p.INTERVAL, "cadence_changed")
        if previous is not None:
            p.require(previous["end_ns"] <= row["start_ns"], "stream_clock_reversal")
            elapsed = row["end_ns"] - previous["end_ns"]
            periods.append(elapsed)
            if elapsed > p.GAP or row["start_ns"] - previous["start_ns"] > p.GAP:
                gaps.append(row["event"])
                first = confirmation = None
        previous = row
        while relevant and relevant[0]["start_ns"] <= row["end_ns"]:
            bind = relevant.pop(0)
            if first:
                returns.append(bind["event"])
            first = confirmation = None
            last_positive = bind
        if not _valid(row):
            invalid.append(row["event"])
            first = confirmation = None
        elif row["state"] == "PRESENT":
            if first:
                returns.append(row["event"])
            first = confirmation = None
            last_positive = row
        elif last_positive is None or row["start_ns"] >= last_positive["end_ns"]:
            first = first or row
            if not confirmation and row["start_ns"] - first["end_ns"] >= p.SECOND:
                confirmation = row
    if relevant:
        if first:
            returns.append(relevant[0]["event"])
        first = confirmation = None
        last_positive = relevant[-1]
    return dict(first=first, confirmation=confirmation, last_positive=last_positive,
                returns=returns, gaps=gaps, invalid=invalid, n=len(samples),
                median_period_ns=statistics.median(periods) if periods else None,
                max_period_ns=max(periods,default=None))


def reference(streams, binds):
    selected = {}
    for key, samples in _streams(streams).items():
        conf = _run(samples, binds)["confirmation"]
        if conf is None:
            return None
        selected[key] = conf["event"]
    return selected


def _bounds(channels, refs, clocks):
    if not refs:
        return None
    p.require(refs.keys() == channels.keys(), "partial_reference")
    confirms = []
    for key, rows in channels.items():
        matched = [r for r in rows if r["event"] == refs[key]]
        p.require(len(matched) == 1 and _valid(matched[0]) and matched[0]["state"] == "ABSENT",
                  "invalid_reference")
        confirms.append(_point(matched[0], clocks)["bounds_ns"])
    return [max(i) for i in zip(*confirms)]


def deadline(streams, clocks, refs, long):
    ref = _bounds(_streams(streams), refs, clocks)
    return ref[1] + contract(long)["original_s"] * p.SECOND if ref else None


def snapshot(streams, clocks, target):
    """Encadrer l'échéance par la dernière lecture assurément passée et la première assurément ultérieure."""
    out = {}
    for key, rows in _streams(streams).items():
        left = right = None
        if target is not None:
            for row in rows:
                if not _valid(row):
                    continue
                bounds = p.utc_bounds(row, clocks)
                p.require(bounds, "missing_clock")
                if bounds[1] <= target:
                    left = row
                if bounds[0] >= target:
                    right = row
                    break
        out[key] = dict(before=_point(left,clocks), reached=_point(right,clocks))
    return dict(target_ns=target, streams=out, covered=all(r["reached"] for r in out.values()))


def assess(streams, clocks, refs, long, binds):
    channels = _streams(streams)
    ref = _bounds(channels, refs, clocks)
    original = deadline(streams, clocks, refs, long)
    limit = original + LIMIT_S * p.SECOND if ref else None
    legacy = snapshot(streams, clocks, original)
    latest = {}
    observed = {}
    for key, samples in channels.items():
        data = _run(samples, binds)
        for k in ("confirmation", "first", "last_positive"):
            data[k] = _point(data[k], clocks)
        data["last"] = _point(samples[-1], clocks)
        if data["confirmation"]:
            latest[key] = data["confirmation"]["bounds_ns"][1]
        observed[key] = data
    # Une instance CRI ou API peut précéder sa liaison PID, y compris sur le second worker.
    known = {(r["host"],c["uid"],c["cid"]) for r in binds if r["state"] == "PRESENT"
             for c in r["items"] if c["running"]}
    active = {(c.get("node") if k=="api" else h,c["uid"],c.get("cid"))
              for (k,h),rows in streams.items() if k != "linux" for row in rows
              if row["state"] == "PRESENT" for c in row["items"] if c["running"]}
    missing = sorted(active - known, key=str)
    target = None
    if ref and len(latest) == 5:
        target = max(ref[1], max(latest.values())) + (contract(long)["original_s"] + EXTRA_S) * p.SECOND
    for data in observed.values():
        last = data["last"]
        data["met"] = bool(target and last["state"] == "ABSENT"
                           and target <= last["bounds_ns"][0] and last["bounds_ns"][1] <= limit)
    success = bool(legacy["covered"] and all(d["met"] for d in observed.values()) and not missing)
    return dict(contract=contract(long), reference=refs, reference_ns=ref, legacy=legacy,
                required_ns=target, cap_ns=limit, streams=observed, unbound=[list(i) for i in missing],
                covered=success, censored=not success,
                rearmed=bool(ref and any(observed[k]["confirmation"] is None or
                            observed[k]["confirmation"]["event"] != token for k,token in refs.items())))


def identity(streams, before, binds, digests):
    """Contrôles des liaisons et de la population, sans équivalence PID / activité CPU."""
    result = {}
    base = {(c["uid"],c["cid"]) for c in before}
    cri = {(h,c["uid"],c["cid"]) for (k,h),samples in streams.items() if k=="cri" for r in samples
           if r["state"] == "PRESENT" for c in r["items"] if c["running"]}
    p.require(len(base) == 2, "wrong_baseline")
    for row in binds:
        p.require(row["state"]=="PRESENT" and len(row["items"])==1 and not row["error"] and row["rc"] == 0,
                  "failed_bind")
        item = row["items"][0]
        uid, cid = item["uid"], item["cid"]
        host = row["host"]
        p.require((host,uid,cid) in cri and cid not in result and item["running"] and item["name"]=="app"
                  and item["inode"] > 0 and item["init_pid"] > 0 and int(item["init_ticks"])>0
                  and cid in item["cgroup"].split("/")[-1] and "pod"+uid in item["cgroup"].replace("_","-")
                  and any(v.get("role")=="pid1" for v in item["processes"]), "invalid_binding")
        image_digest = p.digest(item["image_ref"] or item["image_id"])
        p.require(image_digest in digests, "untrusted_image")
        result[cid] = dict(uid=uid, host=host, initial=(uid,cid) in base, digest=image_digest,
                           bind=row["event"], cgroup=item["cgroup"], inode=item["inode"], pid=item["init_pid"],
                           ticks=item["init_ticks"], pod=item["pod"])
    p.require(base.issubset({(v["uid"],cid) for cid,v in result.items()}), "missing_initial_binding")
    for row in binds + [r for (k,h),rows in streams.items() if k=="linux" for r in rows]:
        if row["state"] == "UNKNOWN":
            continue
        for c in row["items"]:
            b = result.get(c["cid"])
            p.require(b and row["host"] == b["host"] and b["uid"] == c["uid"] and c["name"] == "app"
                      and c["pod"] == b["pod"] and c["cgroup"]==b["cgroup"] and c["inode"] == b["inode"]
                      and c["init_pid"] == b["pid"] and c["init_ticks"] == b["ticks"]
                      and p.digest(c["image_ref"] or c["image_id"]) == b["digest"]
                      and bool(c["processes"]) == c["running"], "identity_drift")
            for v in c["processes"]:
                pid1 = v["pid"] == b["pid"] and v["start_ticks"] == b["ticks"]
                p.require(int(v["start_ticks"]) > 0 and v["state"] not in ("Z","X")
                          and v["nspid"][0] == v["pid"] and len(v["nspid"]) >= 2
                          and (v["nspid"][-1] == 1) == pid1 == (v["role"]=="pid1")
                          and (v["cgroup"] == b["cgroup"] or v["cgroup"].startswith(b["cgroup"]+"/")),
                          "process_mismatch")
    for (probe,host), samples in streams.items():
        if probe not in ("cri","api"):
            continue
        for row in samples:
            if row["state"] != "PRESENT":
                continue
            for item in row["items"]:
                if not item["running"]:
                    continue
                b = result.get(item.get("cid"))
                if b:
                    node = item["node"] if probe=="api" else host
                    digest = p.digest(item["image_id"] if probe=="api" else
                                      (item["image_ref"] or item["image_id"]))
                    p.require(item["uid"] == b["uid"] and item["pod"] == b["pod"] and node == b["host"]
                              and digest in digests and (probe=="api" or digest==b["digest"]), "cross_view_drift")
    return result


def timeline(rows, clocks):
    """Séquences successives. Les ruptures sont explicites, sans imputation."""
    out, previous = [], None
    for row in rows:
        point = _point(row, clocks)
        broken = bool(previous and max(row[k] - previous[k] for k in ("start_ns","end_ns")) > p.GAP)
        pop = sorted(point["active"] or [], key=str) if point["active"] is not None else None
        if broken or not out or point["state"] != out[-1]["state"] or pop != out[-1]["active"]:
            out.append(dict(first=point["event"], first_ns=point["bounds_ns"], state=point["state"],
                            active=pop, gap_before=broken, count=0))
        out[-1].update(last=point["event"], last_ns=point["bounds_ns"], count=out[-1]["count"]+1)
        previous = row
    return out
