"""Vérification P1/P4 hors ligne. Relire les échantillons, la source et le transport."""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import statistics

from .p14_panel import panel
from . import p14 as p, p14_live as live, p14_trial as trial, p5_source, p14_follow as verify


def events(path):
    if path.name == "raw.jsonl" and not path.exists():
        checksum = path.with_suffix(".jsonl.sha256")
        path = path.with_suffix(".jsonl.gz")
        p.require(path == path.resolve(strict=True) and checksum == checksum.resolve(strict=True), "linked_journal")
        with gzip.open(path, "rb") as compressed:
            p.require(hashlib.sha256(compressed.read()).hexdigest() == checksum.read_text().split()[0],
                      "corrupt_compressed_journal")
        stream = gzip.open(path, "rt", encoding="utf-8")
    else:
        p.require(path == path.resolve(strict=True), "linked_journal")
        stream = path.open(encoding="utf-8")
    with stream as f:
        for i, line in enumerate(f, 1):
            p.require(line.endswith("\n") and line.strip(), "partial_record")
            row = json.loads(line)
            p.require(row.get("seq", i) == i, "missing_or_duplicate_sequence")
            yield row


def one(rows, probe):
    found = [r for r in rows if r["probe"] == probe]
    p.require(len(found) == 1, "expected_one_" + probe)
    return found[0]


def check_source(path, attempt):
    folder = path / "source"
    public = folder / "public.raw"
    p.require(public == public.resolve(strict=True), "linked_public_key")
    pin = base64.b64encode(public.read_bytes()).decode()
    history = list(events(folder / "evidence_log.jsonl"))
    p.require(len(history) == 2, "wrong_evidence_history")
    for record, kind in zip(history, ("trusted", "revoked")):
        p.require(record["signing_key_b64"] == pin and p5_source.source.verify_statement(record) and
                  record["statement"]["subject"] == p.REF and record["statement"]["status"] == kind
                  and record["statement"]["version"] == history.index(record) + 1, "evidence_signature")
    reads, posts = [], []
    for r in events(folder / "access.jsonl"):
        p.require(r["attempt"] == attempt and r["target"] == trial.TARGET and
                  r["campaign"] == trial.CAMPAIGN and r["subject"] == p.REF and
                  r["start"]["mono_ns"] <= r["end"]["mono_ns"], "wrong_source_event")
        if r["status"] == "OK":
            p.require(r["returncode"] == 0 and r["http_code"] == 200, "source_code")
            stmt = r["record"]["statement"]
            trial.statement(r["record"], pin, stmt["status"])
            p.require(history[stmt["version"] - 1]["payload_sha256"] == r["record"]["payload_sha256"],
                      "unmatched_evidence")
        if r["route"] == "get" and not r.get("observer_probe"):
            reads.append(r)
        elif r["route"] == "revoke":
            posts.append(r)
    p.require(len(posts) == 1 and posts[0]["status"] == "OK", "wrong_post_count")
    p.require(any(r["status"] == "OK" and r["record"]["statement"]["version"] == 1 for r in reads),
              "no_initial_v1")
    return reads, trial.statement(posts[0]["record"], pin, "revoked")


def streams_from(rows, armed):
    starts = armed["arm_events"]
    streams = {}
    for r in rows:
        key = r["probe"], r["host"]
        if "/".join(key) not in starts:
            continue
        if r["event"] == starts["/".join(key)]:
            p.require(key not in streams, "duplicate_arm")
            streams[key] = []
        if key in streams:
            if r["state"] != "UNKNOWN":
                p.require(r["rc"] == 0 and r["error"] is None and
                          any(c["running"] for c in r["items"]) == (r["state"] == "PRESENT"),
                          "inconsistent_probe")
            streams[key].append(r)
    p.require(len(streams) == 1 + 2 * len(trial.NODES), "missing_stream")
    for (probe, host), samples in streams.items():
        expected = {(c["uid"], c["cid"]) for c in armed["baseline"] if probe == "api" or c["node"] == host}
        p.require({(c["uid"], c["cid"]) for c in samples[0]["items"] if c["running"]} == expected,
                  "inconsistent_start")
    return streams


def clock_bounds(rows, armed, count=2):
    clocks = {(armed["host"], armed["boot"]): [-1_000, 1_000]}
    bundles = [r["records"] for r in rows if r["probe"] == "sync_bounds"]
    p.require(len(bundles) == count, "missing_clock_check")
    for bundle in bundles:
        for node in trial.NODES:
            options = [r for r in bundle if r["host"] == node]
            p.require(len(options) == 3, "missing_clock_roundtrip")
            best = min(options, key=lambda x: x["roundtrip_ns"])
            key = node, best["boot"]
            a, b = best["offset_bounds_ns"]
            p.require(a <= b and b - a < 500_000_000, "clock_shift")
            lo, hi = clocks.get(key, (a, b))
            clocks[key] = [min(lo, a), max(hi, b)]
    return clocks


def sensitivity_table(streams, before, clocks, timing):
    result = {}
    for stable_ms, gap_ms, error_ms in ((500, 750, 0), (1500, 750, 0), (1000, 500, 0),
                                         (1000, 1000, 0), (1000, 750, 1), (1000, 750, 10)):
        adjust = error_ms * 1_000_000
        shifted = {k: [v[0] - adjust, v[1] + adjust] for k, v in clocks.items()}
        try:
            obs = live.analyze(streams, before, shifted, stable_ns=stable_ms * 1_000_000, gap_ns=gap_ms * 1_000_000)
        except ValueError as exc:
            if str(exc) != "clock_invalid":
                raise
            result[f"stable{stable_ms}_gap{gap_ms}_clock{error_ms}ms"] = dict(confirmed=None,
                contrasts_ns=None, orders={}, error="clock_invalid")
            continue
        metrics = p.contrasts(obs["api"], obs["cri"], obs["initial_stop"], timing["t0"], timing["t_state"])
        result[f"stable{stable_ms}_gap{gap_ms}_clock{error_ms}ms"] = dict(confirmed=obs["confirmed"],
                     contrasts_ns=metrics, orders={k: p.order(v) for k, v in metrics.items()})
    return result


def check_journal(rows, meta):
    """Exiger la même cible de laboratoire et la liaison exacte au CRI antérieur."""
    seen = {}
    for row in rows:
        trial.check_event(row, meta)
        if row["probe"] == "cri" and row["state"] == "PRESENT" and row["rc"] == 0 and not row["error"]:
            for item in row["items"]:
                if item["running"]:
                    seen[row["host"], row["boot"], item["cid"]] = item
        if row["probe"] == "bind":
            target = row["binding_target"]
            cri = seen.get((row["host"], row["boot"], target["cid"]))
            p.require(cri and cri.get("running") is True and all(cri.get(k) == v for k,v in target.items()),
                      "binding_target_without_cri")


def replay(attempt, pilot=False, sensitivity=True):
    path = live.ROOT / ("pilots" if pilot else "raw") / p5_source.checked_id(attempt)
    p.require(path.resolve(strict=True) == path, "linked_attempt")
    rows = list(events(path / "raw.jsonl"))
    p.require(rows and len(set(r["event"] for r in rows)) == len(rows), "event_id_collision")
    keys = ("target", "campaign", "attempt", "namespace", "profile", "block", "pilot", "long", "experiment", "series")
    meta = {k: rows[0][k] for k in keys}
    p.require(meta["campaign"] == trial.CAMPAIGN and meta["attempt"] == attempt and
              meta["target"] == trial.TARGET and meta["pilot"] == pilot, "attempt_mismatch")
    check_journal(rows, meta)
    p.require(rows[-1]["probe"] == "finished", "trial_incomplete")
    exits = [r for r in rows if r["probe"] == "docker_agent"]
    p.require(len(exits) == 2 and all(r["rc"] == 0 for r in exits), "agent_exit")
    armed = one(rows, "armed")
    before = armed["baseline"]
    p.require(len(before) == 2 and len({c["uid"] for c in before}) == 2 and
              len({c["cid"] for c in before}) == 2 and all(c["ready"] and not c["deleting"]
              and c["running"] and c["restarts"] == 0 and c["image"] == p.REF
              and p.digest(c["image_id"]) in trial.DIGESTS and c["grace_s"] == p.PROFILES[meta["profile"]][0]
              and meta["profile"] in c["command_ok"] for c in before), "invalid_baseline")
    control = one(rows, "control_ok")
    revoke = one(rows, "revoke")
    p.require(control["end_ns"] - control["start_ns"] >= 5 * p.SECOND and
              control["end_ns"] <= revoke["start_ns"], "invalid_control")
    streams = streams_from(rows, armed)
    clocks = clock_bounds(rows, armed)
    for (probe, host), samples in streams.items():
        expected = {(c["uid"], c["cid"]) for c in before if probe == "api" or c["node"] == host}
        for sample in samples:
            if sample["arrival_ns"] > control["end_ns"]:
                break
            p.require(sample["state"] != "UNKNOWN" and
                      {(c["uid"], c["cid"]) for c in sample["items"] if c["running"]} == expected,
                      "control_activity_changed")
    obs = live.analyze(streams, before, clocks)
    obs.update(clocks=[{"host": k[0], "boot": k[1], "offset_bounds_ns": interval}
                       for k, interval in clocks.items()], arm_events=armed["arm_events"])
    reads, rec = check_source(path, attempt)
    p.require(rec == revoke["result"], "revoke_mismatch")
    available = one(rows, "availability")
    p.require(available["result"] == rec, "availability_mismatch")
    t0 = [trial.utc_ns(rec["issued_at"]), trial.utc_ns(rec["committed"]) + 999]
    p.require(revoke["start_utc_ns"] <= t0[0] <= t0[1] <= revoke["end_utc_ns"] + 999, "bad_t0")
    statuses = [r for r in rows if r["probe"] == "ata"]
    p.require(len({r["result"]["uid"] for r in statuses}) == 1, "ata_uid_changed")
    p.require(all(r["result"]["trust"] == "TRUSTED" and r["result"]["action"] != "evict"
                  for r in statuses if control["start_ns"] <= r["start_ns"] <= control["end_ns"]),
              "control_state_changed")
    v2 = next((r for r in reads if r["status"] == "OK" and r["record"]["statement"]["version"] == 2), None)
    changed = next((r for r in statuses if r["result"]["trust"] == "REVOKED"), None)
    read_lower = v2["start"]["utc_ns"] if v2 else None
    via = trial.transport(attempt, meta["namespace"], read_lower, changed["end_utc_ns"] if changed else None, changed)
    outer = state = None
    if changed:
        p.require(v2 and via.get("calls") and changed["result"]["transition"]["to"] == "REVOKED",
                  "uncorroborated_change")
        prev = statuses[statuses.index(changed) - 1]
        outer = [max(t0[0], read_lower, prev["start_utc_ns"]), changed["end_utc_ns"]]
        inner = via.get("persisted") or outer
        state = [max(outer[0], inner[0]), min(outer[1], inner[1])]
        p.require(state[0] <= state[1], "status_transport_disjoint")
    timing = dict(t0=t0, t_state=state, source_publication_issued=rec["issued_at"],
                  source_committed=rec["committed"],
                  availability=[available["start_utc_ns"], available["end_utc_ns"]],
                  controller_get=[read_lower, v2["end"]["utc_ns"]] if v2 else None,
                  transition_record=changed["result"]["transition"] if changed else None,
                  decision=via.get("decision"), eviction_request=via.get("eviction_request"),
                  state_outer_interval=outer, transport=via.get("calls"), status_link=via.get("status_link"))
    contrasts = p.contrasts(obs["api"], obs["cri"], obs["initial_stop"], t0, state)
    protocol = verify.contract(meta["long"])
    p.require(one(rows, "plan")["protocol"] == protocol, "protocol_changed")
    confirmed = [r for r in rows if r["probe"] == "confirmed"]
    end = one(rows, "observation_end")
    p.require(len(confirmed) <= 1 and end["post_confirmation_target_s"] == protocol["original_s"],
              "reference_count_or_delay")
    confirmed = confirmed[0] if confirmed else None
    expected_follow = protocol["original_s"]
    follow = end["observed_mono_s"] - confirmed["observed_mono_s"] if confirmed else 0.0
    witnesses = [r for r in rows if r["probe"] == "witness"]
    p.require(all(r["seq"] < armed["seq"] and r["boot"] == streams["linux",r["host"]][0]["boot"]
                  and r["scope"] == meta["namespace"] for r in witnesses), "witness_outside_trial")
    verified = verify.witnesses(witnesses, trial.NODES)
    binds = [r for r in rows if r["probe"] == "bind"]
    p.require(all(r["boot"]==streams["linux",r["host"]][0]["boot"] and r["scope"]==meta["namespace"]
                  for r in binds), "binding_scope")
    identities = verify.identity(streams, before, binds, trial.DIGESTS)
    def prefix(stop):
        return {key:[r for r in data if r["seq"] < stop["seq"]] for key,data in streams.items()}
    snapshot = [r for r in rows if r["probe"] == "legacy_snapshot"]
    refs = None
    if confirmed:
        p.require(changed and changed["seq"] < confirmed["seq"] < end["seq"] and len(snapshot)==1,
                  "premature_reference")
        refs = verify.reference(prefix(confirmed), [r for r in binds if r["seq"] < confirmed["seq"]])
        p.require(refs and refs == confirmed["reference"], "reference_mismatch")
        marker = snapshot[0]
        p.require(confirmed["seq"] < marker["seq"] < end["seq"], "snapshot_position")
        pre = clock_bounds([r for r in rows if r["seq"] < marker["seq"]], armed, count=1)
        subset = prefix(marker)
        horizon = verify.deadline(subset, pre, refs, meta["long"])
        p.require(marker["snapshot"] == verify.snapshot(subset, pre, horizon)
                  and marker["start_utc_ns"] >= horizon
                  and (marker["snapshot"]["covered"] or
                       marker["start_utc_ns"] >= horizon + verify.LIMIT_S * p.SECOND), "snapshot_mismatch")
    else:
        p.require(not snapshot and end["start_ns"] >= available["end_ns"] +
                  verify.BEFORE_REFERENCE_S*p.SECOND, "early_reference_timeout")
    stopped = prefix(end)
    assessed = verify.assess(stopped, clocks, refs, meta["long"],
                             [r for r in binds if r["seq"] < end["seq"]])
    reason = "covered" if assessed["covered"] else ("cap" if refs else "reference_timeout")
    p.require(reason == end["reason"] and (reason != "cap" or end["start_utc_ns"] >= assessed["cap_ns"]),
              "short_followup")
    status = "ok" if obs["confirmed"] and changed and assessed["covered"] else "censored"
    if obs["reappeared"] or (changed and changed["result"]["action"] != "evict"):
        status = "failed"
    owners = [r for r in rows if r["probe"] == "owners" and r["seq"] > end["seq"]]
    result = dict(meta, status=status, complete=True, timing_ns=timing, observers=obs, control=control,
                  follow_s=follow, final_owners=owners[0].get("items", []),
                  followup=assessed, witnesses=verified, bindings=identities,
                  evidence=dict(ref=p.REF, v1=True, v2=True, controller_v2=bool(v2),
                                reads=len(reads), failed_reads=sum(r["status"] != "OK" for r in reads)),
                  contrasts_ns=contrasts)
    summary = path / "summary.json"
    p.require(summary.resolve(strict=True) == summary, "linked_summary")
    stored = json.loads(summary.read_text())
    diffs = sorted(k for k in result.keys() | stored.keys() if result.get(k) != stored.get(k))
    cost = {}
    for key, samples in streams.items():
        elapsed = [s["end_ns"] - s["start_ns"] for s in samples]
        gaps = [b["end_ns"] - a["end_ns"] for a, b in zip(samples, samples[1:])]
        cost["/".join(key)] = dict(samples=len(samples), duration_ns=sum(elapsed),
              cadence_median_ns=statistics.median(gaps) if gaps else None,
              missing_periods_estimate=sum(max(0, round(d / p.INTERVAL) - 1) for d in gaps),
              unknown=sum(s["state"] == "UNKNOWN" for s in samples))
    result["validation"] = dict(events=len(rows), source_gets=len(reads), diffs=diffs, matched=not diffs,
        status_put_unique=bool(via.get("persisted")), observation_cost=cost,
        state_evidence="attributed" if via.get("status_link") else "GET_bounds_required",
        patch_bounds_ns=[[r["start_ns"], r["headers_ns"]] for r in via.get("calls", {}).get("patch", [])],
        eviction_bounds_ns=[[r["start_ns"], r["headers_ns"]] for r in via.get("calls", {}).get("evict", [])])
    successful = [r for r in via.get("calls", {}).get("status", []) if r["code"] == 200 and not r["failed"]]
    result["validation"]["status_candidates_ns"] = [[r["start_ns"], r["headers_ns"]] for r in successful]
    result["post_confirmation_target_s"] = expected_follow
    result["final_observations"] = {}
    for key, samples in streams.items():
        last_sample = samples[-1]
        history = p.windows(samples)
        segments = history["sequences"]
        latest = segments[-1] if segments and last_sample["state"] == "ABSENT" else None
        result["final_observations"]["/".join(key)] = dict(event=last_sample["event"], state=last_sample["state"],
                seen_ns=p.utc_bounds(last_sample, clocks),
                active_cids=([c["cid"] for c in last_sample["items"] if c["running"]]
                             if last_sample["state"] != "UNKNOWN" else None),
                last_negative_run=p.utc_bounds(latest["first"], clocks) if latest else None,
                last_confirmation=(p.utc_bounds(latest["confirmation"], clocks)
                                   if latest and latest["confirmation"] else None))
    before_end = [r for r in rows if r["seq"] < end["seq"]]
    result["processes"] = process_history(before_end, stopped, clocks, timing)
    result["episodes"], result["global_stop"] = recurrence(before_end, stopped, before, clocks, timing,
                                                           include_initial=True)
    result["reappearances"] = [ep for ep in result["episodes"] if ep["new_cid"] or ep["episode"] > 1]
    result["streams_at_stop"] = {"/".join(key):verify.timeline(samples, clocks)
                                 for key,samples in stopped.items()}
    result["post_stop_activity"] = [r["event"] for r in rows if r["seq"] > end["seq"]
                                   and r["probe"] in ("linux","cri","bind","api") and r["state"]!="ABSENT"]
    if assessed["censored"] or result["post_stop_activity"]:
        result["global_stop"] = {"first":None, "confirmed":None, "cessation":None}

    result["global_contrasts_ns"] = p.contrasts(obs["api"], obs["cri"], result["global_stop"], t0, state)
    if sensitivity:
        result["sensitivity"] = sensitivity_table(streams, before, clocks, timing)
    return result


def recurrence(rows, streams, before, clocks, timing, include_initial=False):
    """Séparer les épisodes propres à chaque CID de l'absence de tout le groupe.

    Pour Linux, le premier relevé de processus d'une nouvelle instance peut
    provenir du bind, l'absence de cible dans la table précédente n'est pas
    une preuve d'absence de processus avant ce bind.
    """
    initial = {(c["uid"], c["cid"]) for c in before}
    initial_uid = {c["uid"] for c in before}
    t0 = timing["t0"]
    outputs = []
    final = {}
    binds = {(r["host"], c["uid"], c["cid"]): r for r in rows if r["probe"] == "bind"
             and r["state"] == "PRESENT" for c in r["items"] if c["running"]}
    for (probe, host), samples in streams.items():
        keys = {(c["uid"], c["cid"]) for s in samples if s["state"] == "PRESENT"
                for c in s["items"] if c["running"] and c.get("cid")}
        if probe == "linux":
            keys.update((uid, cid) for h, uid, cid in binds if h == host)
        for key in sorted(keys):
            uid, cid = key
            binding = binds.get((host, uid, cid)) if probe == "linux" else None
            timeline = list(p.project(samples, uid, cid))
            if binding is not None and key not in initial:
                # Ne pas mêler l'horloge de deux hôtes. Le bind et le
                # sondage Linux viennent du même agent sur le même nœud.
                timeline = [s for s in timeline if s["start_ns"] > binding["end_ns"]]
                timeline.insert(0, dict(binding, probe="linux", scope=uid + "/" + cid))
            episodes, previous = [], None
            for sample in timeline:
                if sample["state"] == "UNKNOWN" or sample["end_ns"] - sample["start_ns"] > p.GAP:
                    continue
                if sample["state"] == "PRESENT":
                    if not episodes or episodes[-1].get("after"):
                        episodes.append({"previous": previous, "first": sample, "n": 0})
                    episodes[-1].update(last=sample, n=episodes[-1]["n"] + 1)
                else:
                    if episodes and not episodes[-1].get("after"):
                        episodes[-1]["after"] = sample
                    previous = sample
            for i, episode in enumerate(episodes):
                first, last = episode["first"], episode["last"]
                after = episode.get("after")
                start_obs = p.utc_bounds(first, clocks)
                end_obs = p.utc_bounds(last, clocks)
                prev_obs = p.utc_bounds(episode["previous"], clocks) if episode["previous"] else None
                next_obs = p.utc_bounds(after, clocks) if after else None
                p.require(start_obs and end_obs, "missing_clock_bounds")
                appearance = [prev_obs[0] if prev_obs else t0[0], start_obs[1]] if key not in initial or i else None
                cessation = [end_obs[0], next_obs[1]] if next_obs else None
                duration = p.difference(cessation, appearance)
                if duration:
                    duration[0] = max(duration[0], 0)
                    p.require(duration[1] >= 0, "negative_duration")
                stable = None
                if after:
                    subset = [s for s in timeline if s["start_ns"] >= last["start_ns"]]
                    for s in subset[1:]:
                        if s["state"] == "PRESENT":
                            subset = subset[:subset.index(s)]
                            break
                    stable = p.windows(subset)["stable"]
                if probe == "linux" and i + 1 == len(episodes):
                    if stable:
                        final[key] = {"first": p.utc_bounds(stable["first"], clocks),
                                      "confirmed": p.utc_bounds(stable["confirmation"], clocks),
                                      "cessation": cessation}
                    else:
                        final[key] = {"first": None, "confirmed": None, "cessation": None}
                if key in initial and i == 0 and not include_initial:
                    continue
                selected = next(c for c in first["items"] if c["cid"] == cid)
                outputs.append(dict(uid=uid, cid=cid, host=host, probe=probe, episode=i + 1,
                    initial=key in initial, new_uid=uid not in initial_uid, new_cid=key not in initial,
                    pid=selected.get("init_pid"), cgroup=selected.get("cgroup"), start_ticks=selected.get("init_ticks"),
                    observations=episode["n"], previous_absent=episode["previous"]["event"] if prev_obs else None,
                    first=first["event"], last=last["event"], first_absent=after["event"] if after else None,
                    confirmation=stable["confirmation"]["event"] if stable else None,
                    appearance_ns=appearance, delay_ns=p.difference(appearance, t0),
                    first_observed_minus_t0_ns=p.difference(start_obs, t0),
                    cessation_ns=cessation, cessation_minus_t0_ns=p.difference(cessation, t0),
                    duration_ns=duration if prev_obs else None,
                    duration_if_after_t0_ns=duration if not prev_obs else None,
                    appearance_conditional_on_t0=bool(not prev_obs and appearance), start_bounded=bool(prev_obs),
                    observed_duration_ns=[max(0,end_obs[0]-start_obs[1]),duration[1] if prev_obs and duration else None],
                    first_observed_ns=start_obs, last_observed_ns=end_obs, final_episode=i+1==len(episodes),
                    minimum_observed_span_ns=max(0, end_obs[0] - start_obs[1]),
                    censored=not bool(cessation)))
    all_cids = initial | {(r["uid"], r["cid"]) for r in outputs}
    no_result = {"first": None, "confirmed": None, "cessation": None}
    overall = p.aggregate({key: final.get(key, no_result) for key in all_cids}, all_cids)
    return outputs, overall




def process_history(rows, streams, clocks, timing):
    """Chaque processus d'un conteneur app identifié par cgroup, PID et start_ticks."""
    out = []
    for (probe, host), samples in streams.items():
        if probe != "linux":
            continue
        tracks = {}
        # Les lectures de liaison couvrent aussi les remplaçants très brefs.
        binds = [r for r in rows if r["probe"] == "bind" and r["host"] == host and r["state"] == "PRESENT"]
        source = sorted(samples + binds, key=lambda x: x["start_ns"])
        for r in source:
            if r["state"] == "UNKNOWN" or r["end_ns"] - r["start_ns"] > p.GAP:
                continue
            for c in r["items"]:
                pid_list = {v["pid"]: v for v in c["processes"]}
                for process in pid_list.values():
                    ident = c["cid"], process["pid"], process["start_ticks"]
                    record = tracks.setdefault(ident, dict(host=host, cid=c["cid"], uid=c["uid"],
                        pid=process["pid"], nspid=process["nspid"], start_ticks=process["start_ticks"],
                        cgroup=c["cgroup"], inode=c["inode"], role="member", observations=0,
                        category="application", image_digest=p.digest(c["image_ref"] or c["image_id"]),
                        first=r, last=r, after=None))
                    if process["role"] == "pid1":
                        record["role"] = "pid1"
                    else:
                        v, seen = process, set()
                        while v and v["pid"] not in seen:
                            seen.add(v["pid"])
                            if v["role"] == "pid1":
                                record["role"] = "descendant"
                                break
                            v = pid_list.get(int(v["ppid"]))
                    record["last"] = r
                    record["observations"] += 1
        for record in tracks.values():
            first, last = record["first"], record["last"]
            following = next((r for r in samples if r["start_ns"] >= last["end_ns"] and
                              r["state"] != "UNKNOWN" and r["end_ns"] - r["start_ns"] <= p.GAP and
                              any(c["cid"] == record["cid"] for c in r["items"])), None)
            end = [p.utc_bounds(last, clocks)[0], p.utc_bounds(following, clocks)[1]] if following else None
            record.update(first=first["event"], last=last["event"], after=following["event"] if following else None,
                          last_presence_ns=p.utc_bounds(last, clocks), exit_ns=end,
                          exit_minus_t0_ns=p.difference(end, timing["t0"]))
            out.append(record)
    by_cid = {}
    for rec in out:
        by_cid.setdefault(rec["cid"], []).append(rec)
    for records in by_cid.values():
        latest = max(r["last_presence_ns"][0] for r in records)
        for rec in records:
            rec["possibly_last"] = not rec["exit_ns"] or rec["exit_ns"][1] >= latest
    return out


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("attempt")
    cli.add_argument("--pilot", action="store_true")
    cli.add_argument("--no-sensitivity", action="store_true")
    args = cli.parse_args()
    answer = replay(args.attempt, args.pilot, not args.no_sensitivity)
    print(json.dumps(answer, indent=2, allow_nan=False))
    raise SystemExit(0 if answer["validation"]["matched"] else 1)



