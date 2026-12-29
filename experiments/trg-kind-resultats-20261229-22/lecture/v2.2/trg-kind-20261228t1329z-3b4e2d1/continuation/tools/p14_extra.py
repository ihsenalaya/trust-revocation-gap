"""Complément P1/P4 sans accès fichier. Les replays et le registre sont fournis par l'appelant.

    from tools.p14_extra import audit
    supplement = audit(plan, allrows, summaries)  # dans src.results.compute

La série principale est seule considérée. P1/partagés regroupe les trois
profils P4. Ne jamais additionner ces deux présentations des mêmes essais.
"""
from collections import Counter, defaultdict

DONE = {"ok", "failed", "censored"}
METRICS = tuple(f"{k}_minus_{origin}" for origin in ("t0", "state")
                for k in ("api_first", "api_confirmed", "cri_first", "cri_confirmed", "linux_stop"))
SECOND = 1_000_000_000


def check(condition, message):
    if not condition:
        raise ValueError(message)


def seconds(v):
    return [x / SECOND for x in v] if v is not None else None


def order(a, b):
    if a is None or b is None:
        return "missing"
    return "before" if a[1] < b[0] else "after" if a[0] > b[1] else "indeterminate"


def latest(intervals):
    return [max(part) for part in zip(*intervals)] if intervals and all(intervals) else None


def episodes(row):
    """Une ligne par sonde et épisode. Identifier une instance par tentative, UID et CID."""
    obs = row["observers"]
    for e in row["reappearances"]:
        view = e["probe"]
        initial_end = latest([v[view]["cessation"] for v in obs["replicas"].values()])
        # Avant le premier bind Linux, aucune lecture de ce cgroup. La borne
        # remontant à t0 dans le replay reste conditionnelle à cette hypothèse.
        bounded = bool(e["previous_absent"])
        start = e["appearance_ns"]
        end = e["cessation_ns"]
        relation = order(start if bounded else None, initial_end)
        if not bounded and initial_end and start[1] < initial_end[0]:
            relation = "before"
        item = dict(attempt=row["attempt"], block=row["block"], profile=row["profile"], long=row["long"],
                    uid=e["uid"], cid=e["cid"], pid=e.get("pid"), new_uid=e["new_uid"], new_cid=e["new_cid"],
                    probe=view, host=e["host"], episode=e["episode"], observations=e["observations"],
                    first=e["first"], last=e["last"], first_absent=e["first_absent"],
                    first_seen_after_t0_s=seconds(e["first_observed_minus_t0_ns"]),
                    start_after_t0_s=seconds(e["delay_ns"]) if bounded else None,
                    end_after_t0_s=seconds(e["cessation_minus_t0_ns"]),
                    span_min_s=e["minimum_observed_span_ns"] / SECOND,
                    duration_s=seconds(e["duration_ns"]) if bounded else None,
                    duration_if_started_after_t0_s=None if bounded else seconds(e["duration_ns"]),
                    start_vs_initial_end=relation, start_bounded=bounded, end_censored=e["censored"])
        for key in ("api", "cri"):
            ref = obs[key]["confirmed"]
            item["start_vs_" + key + "_confirmation"] = order(start if bounded else None, ref)
            item["end_vs_" + key + "_confirmation"] = order(end, ref)
            # Intersection de la fenêtre d'activité et de l'après-confirmation.
            # Une borne haute d'activité inconnue reste inconnue en cas de censure.
            item["duration_after_" + key + "_confirmation_s"] = (
                seconds([max(0, end[0] - max(start[1], ref[1])),
                         max(0, end[1] - (max(start[0], ref[0]) if bounded else ref[0]))])
                if end and ref else None)
        yield item


def followup(row):
    obs = row["observers"]
    common = latest([obs[k]["confirmed"] for k in ("api", "cri", "linux")])
    final = [r["seen_ns"] for r in row["final_observations"].values()]
    # Durée dont toutes les sondes ont encore un échantillon après les
    # confirmations observées. Le temps monotone du gestionnaire est distinct.
    seen = ([(min(v[0] for v in final) - common[1]) / SECOND,
             (min(v[1] for v in final) - common[0]) / SECOND] if common and len(final) == 5 and all(final) else None)
    clean = len(obs["stats"]) == 5 and all(not v["unknown"] and not v["gaps"] for v in obs["stats"].values())
    return dict(attempt=row["attempt"], manager_s=row["follow_s"], all_streams_after_confirmation_s=seen,
                no_gap_or_unknown_in_trial=clean,
                covered_60_s=bool(row["follow_s"] >= 60 and clean and seen and seen[0] >= 60))


def summarize(ids, grouped, selected):
    cases = [grouped[i] for i in ids if grouped[i]]
    first = [a[0] for a in cases]
    completed = [selected[i] for i in ids if i in selected]
    n = len(first)
    def first_metric(k):
        vals = [selected[r["trial"]]["global_contrasts_ns"].get(k)
                if r["status"] in DONE else None for r in first]
        item = dict(usable=sum(v is not None for v in vals), denominator=n)
        if k.endswith("_minus_t0"):
            item["horizons"] = {}
            for h in (10, 45, 90):
                yes = sum(v is not None and v[1] <= h * SECOND for v in vals)
                late = sum(v is not None and v[0] > h * SECOND for v in vals)
                item["horizons"][str(h)] = dict(certain=yes, late=late, undecided=n - yes - late,
                                                proportion_bounds=[yes / n, (n - late) / n] if n else None)
        return item
    return dict(planned=len(ids), launched=n, unrun=len(ids)-n, attempts=sum(map(len, cases)),
                first_status=dict(Counter(r["status"] for r in first)),
                first_metrics={k: first_metric(k) for k in METRICS},
                completed=len(completed), recovered=sum(r["trial"] in selected and r["status"] not in DONE for r in first),
                terminal_status=dict(Counter(r["status"] for r in completed)),
                usable_after_retries={k: sum(r["global_contrasts_ns"].get(k) is not None for r in completed)
                                      for k in METRICS},
                new_uid_trials=sum(bool(r["observers"]["replacement_uids"]) for r in completed),
                new_uid_count=sum(len(set(r["observers"]["replacement_uids"])) for r in completed),
                new_cid_trials=sum(bool(r["observers"]["replacement_cids"]) for r in completed),
                new_cid_count=sum(len(set(r["observers"]["replacement_cids"])) for r in completed),
                any_stream_negative_then_positive=sum(any(s["reappearances"] for s in r["observers"]["stats"].values())
                                                      for r in completed),
                failed_or_censored=sum(r["status"] in {"failed", "censored"} for r in completed))


def audit(plan, attempts, replays):
    planned = [r for r in plan["main"] if r["exp"] in {"p1", "p4"}]
    by_id = {r["id"]: r for r in planned}
    check(len(planned) == len(by_id), "duplicate trial in plan")
    readings = [r for r in replays if not r["pilot"]]
    available = {r["attempt"]: r for r in readings}
    check(len(available) == len(readings), "duplicate replay")
    grouped, selected, groups, blocks = defaultdict(list), {}, defaultdict(list), defaultdict(dict)
    for t in planned:
        if t["exp"] == "p4":
            groups["P1/shared"].append(t["id"])
            groups["P4/" + t["profile"]].append(t["id"])
            check(t["profile"] not in blocks[t["block"]], "duplicate profile in block")
            blocks[t["block"]][t["profile"]] = t["id"]
        else:
            groups["P1/long"].append(t["id"])
    for a in attempts:
        if a["stage"] != "main" or a["plan"]["exp"] not in {"p1", "p4"}:
            continue
        i = a["trial"]
        check(i in by_id and a["plan"] == by_id[i] and i not in selected, "unknown or repeated trial")
        chain = grouped[i]
        check(a.get("retry_of") == (chain[-1]["attempt"] if chain else None), "retry mismatch")
        chain.append(a)
        if a["status"] in DONE:
            r = available.pop(a["attempt"])
            t = by_id[i]
            check(r["complete"] and r["validation"]["matched"] and r["status"] == a["status"] and
                  (r["profile"], r["block"], r["long"]) == (t["profile"], t["block"], t["exp"] == "p1"),
                  "replay/registry mismatch")
            selected[i] = r
    check(not available, "unregistered replay")
    pairs = {}
    for kind in ("first", "after_retries"):
        eligible = {i: r for i, r in selected.items() if kind != "first" or grouped[i][0]["status"] in DONE}
        both = [(d["grace0"], d["sigterm"]) for d in blocks.values()
                if d.get("grace0") in eligible and d.get("sigterm") in eligible]
        pairs[kind] = dict(planned_blocks=len(blocks), observed_pairs=len(both),
                           complete_triplets=sum(len(d) == 3 and all(i in eligible for i in d.values())
                                                 for d in blocks.values()),
                           usable={k: sum(all(eligible[i]["global_contrasts_ns"].get(k) is not None for i in pair)
                                          for pair in both) for k in METRICS})
    return dict(cells={k: summarize(ids, grouped, selected) for k, ids in groups.items()}, pairs=pairs,
                long_followup=[followup(r) for r in selected.values() if r["long"]],
                episodes=[e for r in selected.values() for e in episodes(r)])
