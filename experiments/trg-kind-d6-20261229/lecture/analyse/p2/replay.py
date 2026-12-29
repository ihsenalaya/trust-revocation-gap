#!/usr/bin/env python3
"""Rejeu P2 autonome. Les résultats privés interviennent seulement dans la comparaison finale."""
import argparse
import hashlib
import collections
import csv
import json
from pathlib import Path
import re
import statistics
import sys

# Transcription vérifiable du plan publié. Les majuscules indiquent un trajet inter-nœuds.
PLAN = "QqQcQCqqqCQqQQcqqCQqQcqQcQQqCQqqqqQCqQcQ"
FLOWS = ("target", "witness", "target_health", "witness_health")
NS = 1_000_000_000
LIMIT = 5_000_000
STEP = 250_000_000
GAP = 500_000_000
TIMEOUT = 180_000_000
CODES = ("OK", "PROBE_ERROR", "HTTP_ERROR", "IDENTITY_ERROR", "REFUSED", "TIMEOUT",
         "TARGET_UNAVAILABLE")
LOSSES = {"REFUSED", "TIMEOUT"}
FAULTS = {"PROBE_ERROR", "IDENTITY_ERROR"}


class Invalid(Exception):
    """Diagnostics publics à contenu constant, sans sérialisation des données d’entrée."""


def must(b, reason):
    if not b:
        raise Invalid(reason)


def integer(n):
    must(type(n) is int, "entier manquant ou incorrect")
    return n


def alias(v, tag):
    must(isinstance(v, str) and re.fullmatch(tag + r"[0-9]{6}", v), "alias non conforme")
    return v


def interval(times):
    must(type(times) is list and len(times) == 2, "intervalle absent")
    lo, hi = map(integer, times)
    must(lo <= hi, "intervalle inversé")
    return lo, hi


def unique(xs):
    return len(set(xs)) == len(xs)


def no_duplicates(pairs):
    must(len(pairs) == len(dict(pairs)), "clé JSON dupliquée")
    return dict(pairs)


def nonfinite(_):
    raise Invalid("valeur non finie")


def records(path):
    must(path.is_file() and not path.is_symlink(), "table absente ou inaccessible")
    with path.open(encoding="utf-8") as file:
        for line in file:
            item = json.loads(line, object_pairs_hook=no_duplicates, parse_constant=nonfinite)
            must(type(item) is dict, "objet attendu")
            yield item


def slots():
    return [dict(experiment="P2", trial=n, block=(n - 1) // 4 + 1,
                 arm="quarantine" if code.lower() == "q" else "control",
                 placement="inter" if code.isupper() else "intra")
            for n, code in enumerate(PLAN, 1)]


def identities(attempt, slot):
    ids = attempt["identities"]
    roles = ("target", "witness", "client")
    must(all(r in ids for r in roles), "identités incomplètes")
    for key, tag in (("uid", "U"), ("ip", "I"), ("name", "P")):
        must(unique([alias(ids[r][key], tag) for r in roles]), "collision d’identité")
    t, w, c = (alias(ids[r]["node"], "N") for r in roles)
    must(t == w and (t == c) == (slot["placement"] == "intra"), "placement inattendu")
    return ids


def clocks_and_probes(attempt, ids):
    """Vérifier population, séries, horloges et cadence programmée avant tout appariement."""
    epoch = attempt["epoch"]
    clock = alias(attempt["clock_id"], "C")
    offsets = [integer(epoch["utc_ns"]) - integer(epoch["mono_ns"])]
    groups = {f: [] for f in FLOWS}
    seen, boots, schedule = set(), {clock}, {}
    discontinuities = 0
    for p in attempt["probes"]:
        eid, flow = alias(p["event_id"], "E"), p["flow"]
        must(eid not in seen and flow in groups, "sonde dupliquée ou flux inconnu")
        seen.add(eid)
        local = flow.endswith("_health")
        to = ids[flow.split("_")[0]]
        actor = to if local else ids["client"]
        must(p["observer_uid"] == actor["uid"] and p["node"] == actor["node"]
             and p["dest_uid"] == to["uid"] and integer(p["dest_port"]) == 8080
             and p["source_ip"] == ("loopback" if local else actor["ip"])
             and p["dest_ip"] == ("loopback" if local else to["ip"]),
             "sonde hors du trajet déclaré")
        rc = integer(p["rc"])
        must(p["schema"] == "p2/1" and 0 <= rc < len(CODES) and p["status"] == CODES[rc]
             and (p["error"] is None) == (rc == 0) and integer(p["timeout_ns"]) == TIMEOUT
             and (rc == 1 or 0 < integer(p["source_port"]) <= 65535)
             and (rc != 0 or (integer(p["http"]) == 200 and p["response_uid"] == to["uid"])),
             "résultat HTTP incohérent")
        boots.add(alias(p["clock_id"], "C"))
        seq = integer(p["seq"])
        mono = integer(p["start_mono_ns"])
        duration = integer(p["end_mono_ns"]) - mono
        start = integer(p["start_utc_ns"])
        wall = integer(p["end_utc_ns"]) - start
        res = integer(p["utc_resolution_ns"])
        must(seq >= 0 and res >= 1 and integer(p["monotonic_resolution_ns"]) >= 1
             and integer(p["cpu_ns"]) >= 0 and duration >= 0, "temps de sonde incohérent")
        offsets.append(start - mono)
        discontinuities += int(wall < 0 or abs(wall - duration) > max(LIMIT, 3 * res))
        anchor = mono - integer(p["scheduling_lag_ns"]) - seq * STEP
        must(schedule.setdefault(actor["uid"], anchor) == anchor, "cadence programmée incohérente")
        groups[flow].append(p)
    for group in groups.values():
        group.sort(key=lambda r: r["seq"])
        for x, y in zip(group, group[1:]):
            must(x["seq"] < y["seq"] and x["end_mono_ns"] <= y["start_mono_ns"],
                 "numéro dupliqué ou mesures simultanées dans un flux")
    span = max(offsets) - min(offsets)
    return groups, dict(samples=len(seen), same_clock=len(boots) == 1, span_ns=span,
                        limit_ns=LIMIT, discontinuities=discontinuities,
                        valid=len(boots) == 1 and span <= LIMIT and not discontinuities)


def start(p):
    return p["start_utc_ns"] - p["utc_resolution_ns"]


def end(p):
    return p["end_utc_ns"] + p["utc_resolution_ns"]


def consecutive(x, y):
    return y["seq"] == x["seq"] + 1 and 0 < y["start_mono_ns"] - x["start_mono_ns"] <= GAP


def streak(group, accept):
    seq = []
    for p in group:
        if not accept(p):
            seq = []
            continue
        if seq and not consecutive(seq[-1], p):
            seq = []
        seq.append(p)
        if len(seq) == 5:
            return seq
    return []


def success(p):
    return p["rc"] == 0


def lost(p):
    return p["status"] in LOSSES


def probe_info(group):
    periods = [b["start_mono_ns"] - a["start_mono_ns"] for a, b in zip(group, group[1:])]
    return dict(n=len(group), counts=dict(collections.Counter(p["status"] for p in group)),
                cpu_ns=sum(p["cpu_ns"] for p in group),
                request_time_ns=sum(p["end_mono_ns"] - p["start_mono_ns"] for p in group),
                median_period_ns=statistics.median(periods) if periods else None,
                max_period_ns=max(periods, default=None))


def windows(groups, t0):
    lo, hi = t0
    finish = lo + 60 * NS
    baseline, exposure, info = {}, {}, {}
    for flow, seq in groups.items():
        before = [p for p in seq if end(p) < lo][-5:]
        must(streak(before, success) and hi - end_min(before[-1]) <= GAP,
             "cinq succès initiaux récents requis sur chaque flux")
        baseline[flow] = [p["event_id"] for p in before]
        subset = [p for p in seq if start(p) > hi and end(p) <= finish]
        exposure[flow] = subset
        covered = bool(subset and subset[0]["start_utc_ns"] + subset[0]["utc_resolution_ns"] - lo <= GAP
                       and finish - end_min(subset[-1]) <= GAP
                       and all(consecutive(a, b) for a, b in zip(subset, subset[1:]))
                       and all(p["status"] not in FAULTS for p in subset))
        info[flow] = dict(probe_info(subset), coverage=covered, errors=sum(not success(p) for p in subset))
    return baseline, exposure, info


def end_min(p):
    return p["end_utc_ns"] - p["utc_resolution_ns"]


def recover(groups, removal):
    lo, hi = removal
    out = {}
    for key, group in groups.items():
        subset = [p for p in group if start(p) > hi and end(p) <= lo + 15 * NS]
        restored = streak(subset, success)
        out[key] = (dict(probes=[p["event_id"] for p in restored],
                         elapsed_ns=[end_min(restored[-1]) - hi, end(restored[-1]) - lo])
                    if restored else None)
    return out


def source(attempt, arm, t0):
    """Relier le changement de version aux lectures de la même source et du même sujet."""
    src = attempt["source"]
    subject = alias(src["subject"], "F")
    uid = alias(src["ata_uid"], "U")
    ata = attempt["ata"]["before"]
    must(ata["uid"] == uid and ata["subject"] == subject and ata["state"] == "TRUSTED"
         and ata["generation"] == ata["observed"] and ata["action"] in (None, ""),
         "évaluation initiale de confiance incohérente")
    reads = {}
    for row in src["reads"]:
        event_id = alias(row["event_id"], "S")
        must(event_id not in reads and row["subject"] == subject and integer(row["version"]) > 0
             and row["state"] in ("trusted", "revoked"), "lecture de source ambiguë")
        alias(row["payload"], "Y")
        interval([row["start_ns"], row["end_ns"]])
        reads[event_id] = row
    first = src["before"]
    must(first == reads.get(first["event_id"]) and first["state"] == "trusted",
         "état de confiance initial non établi")
    rev = src["revoke"]
    if t0 is None:
        must(rev is None and src["after"] is None and all(
             r["state"] == "trusted" and r["version"] == first["version"]
             and r["payload"] == first["payload"] for r in reads.values()), "révocation avant le départ")
        return {"reads": len(reads), "revoked": False}
    lo, hi = t0
    after = src["after"]
    must(first["end_ns"] < lo and after == reads.get(after["event_id"])
         and first["event_id"] != after["event_id"]
         and lo <= after["end_ns"] <= attempt["after_ns"], "lectures non distinctes ou hors fenêtre")
    out = dict(reads=len(reads), revoked=rev is not None, before=first["event_id"],
               after=after["event_id"], read_ns=[after["start_ns"], after["end_ns"]])
    if arm == "control":
        must(rev is None and lo == hi and all(
             r["state"] == "trusted" and r["version"] == first["version"]
             and r["payload"] == first["payload"] for r in reads.values()), "témoin révoqué")
    else:
        must(rev and interval([rev["start_ns"], rev["end_ns"]]) == t0
             and alias(rev["event_id"], "S") not in reads and rev["state"] == "revoked"
             and rev["subject"] == subject and integer(rev["version"]) == after["version"] == first["version"] + 1
             and rev["payload"] == after["payload"] != first["payload"]
             and after["state"] == "revoked" and lo <= integer(rev["issued_ns"]) + 999
             and rev["issued_ns"] <= integer(rev["committed_ns"]) <= min(hi, after["end_ns"]),
             "révocation non reliée à la lecture")
        for r in reads.values():
            ref = first if r["state"] == "trusted" else after
            must((r["version"], r["payload"]) == (ref["version"], ref["payload"])
                 and (r["start_ns"] <= hi if ref is first else r["end_ns"] >= rev["committed_ns"]),
                 "chronologie contradictoire de la source")
        out.update(issued_ns=rev["issued_ns"], committed_ns=rev["committed_ns"])
    return out


def lifecycle(attempt, ids, src, t0):
    p, d = attempt["policy"], attempt["deletion"]
    if p is None:
        must(d is None, "retrait sans règle")
        return None, None
    uid = alias(p["uid"], "U")
    rv = alias(p["rv"], "R")
    must(uid not in {x["uid"] for x in ids.values() if isinstance(x, dict)}
         and uid != attempt["source"]["ata_uid"], "collision d’identifiant de règle")
    post = interval(p["post_ns"])
    created = interval(p["creation_ns"])
    second = integer(p["created_second_ns"])
    must(created == (max(second, post[0]), min(second + NS - 1, post[1]))
         and p["namespace"] == attempt["namespace"], "création non recoupée avec le POST")
    alias(p["name"], "P")
    alias(p["reconcile_id"], "J")
    label = interval(p["label_ns"])
    decision = integer(p["decision_ns"])
    must(src["revoked"] and src["read_ns"][1] <= decision <= label[0]
         and label[1] <= post[0] <= created[0] <= created[1] <= post[1] <= attempt["after_ns"]
         and t0[0] <= decision, "chronologie de politique incohérente")
    must(p["prior"] == p["competing"] == [] and p["selected"] == [ids["target"]["uid"]]
         and sorted(p["types"]) == ["Egress", "Ingress"] and not p["ingress"] and not p["egress"]
         and p["watch_added"] == [uid] and p["watch_deleted"] == ([uid] if d else []),
         "règle homonyme, concurrente ou mal ciblée")
    out = dict(uid=uid, creation_ns=list(created), decision_ns=decision, label_ns=list(label),
               post_ns=list(post), elapsed_ns=[created[0] - t0[1], created[1] - t0[0]])
    if d is None:
        return out, None
    removal = interval([d["start_ns"], d["end_ns"]])
    must(d["uid"] == d["precondition_uid"] == uid and d["precondition_rv"] == rv
         and attempt["after_ns"] <= removal[0] and removal[1] + 15 * NS <= attempt["stop_ns"],
         "retrait incorrect ou prématuré")
    return out, removal


def inventory(a):
    samples, obs = a["samples"], a["observation_counts"]
    counts = ("samples","flows","packet_rejected","unsupported","duplicates","uuid_conflicts",
              "realization_rejected","realized","events")
    must(all(integer(obs[k]) >= 0 for k in counts)
         and obs["samples"] == len(samples) and obs["events"] == len(a["events"])
         and obs["realized"] == len(a["realizations"])
         and obs["flows"] == sum(integer(s["flows"]) for s in samples)
         == sum(obs[k] for k in ("events","packet_rejected","unsupported","duplicates")),
         "comptage des observations Cilium incohérent")
    ends = []
    for sample in samples:
        _, end_ns = interval([sample["start_ns"], sample["end_ns"]])
        must(integer(sample["flows"]) >= 0 and integer(sample["errors"]) >= 0
             and end_ns <= integer(sample["hubble_end_ns"]), "échantillon Cilium incohérent")
        if sample["flows"]:
            ends.append(sample["hubble_end_ns"])
    must(not a["events"] or (ends and max(integer(e["time_ns"]) for e in a["events"]) <= max(ends)),
         "événement postérieur à sa collecte")
    return {k: obs[k] for k in counts}


def continuity(a, ids, src, policy, removal):
    """Recouper les instantanés, les changements observés et le collecteur Cilium."""
    t0 = a["t0"]
    ns = alias(a["namespace"], "Z")
    must(a["identities_after"] == ids == a["identities_final"], "identité ou adresse réutilisée")
    scope = a["policy_scope"]
    expected = [policy["uid"]] if policy else []
    must(scope["prior"] == scope["competing"] == [] and scope["after"] == expected
         and scope["final"] == ([] if removal else expected), "inventaire de règles incohérent")
    final = a["ata"]["after"]
    must(final["uid"] == a["source"]["ata_uid"] and final["subject"] == a["source"]["subject"]
         and final["generation"] == final["observed"] and final["generation"] == a["ata"]["before"]["generation"]
         and final["state"] == ("REVOKED" if src["revoked"] else "TRUSTED")
         and final["action"] in (("quarantine",) if src["revoked"] else (None, "")),
         "état de confiance final incohérent")
    must(a["ata"]["final"]["uid"] == final["uid"] and a["ata"]["final"]["subject"] == final["subject"],
         "remplacement de l’évaluation")
    if policy:
        p = a["policy"]
        must(all(p[k] is True for k in ("source_chain", "post_ok", "selector_matches")),
             "chaîne de décision incomplète")
        link = p["chain"]
        label_mono, post_mono = interval(link["label_mono_ns"]), interval(link["post_mono_ns"])
        rid = alias(a["source"]["after"]["request_id"], "Q")
        must(link["request_id"] == rid and link["ata_uid"] == final["uid"]
             and link["state"] == "REVOKED" and link["action"] == "quarantine"
             and integer(link["collector_end_mono_ns"]) <= integer(link["decision_mono_ns"])
             <= label_mono[0] <= label_mono[1] <= post_mono[0], "décision sans lien causal")
    pod_ips = {ids[role]["uid"]: ids[role]["ip"] for role in ("client","target","witness")}
    tracked = []
    flushed = False
    labelled = False
    through = {}
    for kind in ("policies", "cnp", "ccnp", "pods", "ata"):
        watch = a["watches"][kind]
        through[kind] = integer(watch["through_ns"])
        must(watch["contiguous"] is True and through[kind] >= a["stop_ns"],
             "observation interrompue ou trop courte")
        previous = None
        for change in watch["changes"]:
            time = integer(change["through_ns"])
            must((previous is None or previous <= time) and time <= through[kind],
                 "ordre des changements non établi")
            previous = time
            event, uid = change["type"], alias(change["uid"], "U")
            alias(change["rv"], "R")
            must(change["namespace"] == ns, "changement hors périmètre")
            if kind == "policies":
                must(expected == [uid] and time >= t0[0] and not flushed, "règle concurrente")
                if event == "ADDED":
                    tracked.append(uid)
                elif event == "DELETED":
                    must(tracked == expected and removal and time >= removal[0], "retrait non relié")
                    flushed = True
                else:
                    must(event == "MODIFIED" and tracked == expected, "cycle de vie de règle incohérent")
            elif kind == "pods":
                must(event == "MODIFIED" and uid in pod_ips and pod_ips[uid] == change["ip"],
                     "remplacement de pod ou réutilisation d’adresse")
                if uid == ids["target"]["uid"]:
                    must(not labelled or change["selected"] is True, "sélection retirée")
                    labelled = change["selected"] is True
                else:
                    must(not change["selected"], "témoin ou client mis en quarantaine")
            else:
                must(kind == "ata" and uid == final["uid"] and event == "MODIFIED",
                     "cycle de vie concurrent ou évaluation remplacée")
    must(tracked == expected and flushed == bool(removal) and labelled == bool(policy),
         "application de règle non attestée")
    samples, obs = a["samples"], a["observation_counts"]
    must(a["agent_unchanged"] is True and all(s["agent_ok"] is True for s in samples)
         and obs["uuid_conflicts"] == 0, "agent remplacé ou identifiant Hubble ambigu")
    return dict(through_ns=through, policy_observed=bool(tracked), selected=labelled,
                removed=flushed, samples=len(samples), flows=obs["flows"],
                sample_errors=sum(integer(s["errors"]) for s in samples))


def rule_matches(rule, p, tagged):
    return (rule["consistent"] is True and rule["network_policy"] is True
            and rule["name"] == p["name"] and rule["namespace"] == p["namespace"]
            and ((rule["tagged_uid"] is True and rule["uid"] == p["uid"]) or
                 (not tagged and rule["tagged_uid"] is False and rule["uid"] in (None, p["uid"]))))


def realized_samples(attempt, policy, target):
    """Les deux observations d’encadrement doivent porter exactement la même réalisation."""
    samples = []
    for r in attempt["realizations"]:
        a, b = interval([r["start_ns"], r["end_ns"]])
        rules = r["rules"]
        well_formed = ((len(rules) == 1 and rules[0]["ingress"] is None)
                       or (len(rules) == 2 and {q["ingress"] for q in rules} == {True, False}
                           and all(q["default_deny"] and not q["scoped"] for q in rules)))
        if (policy and well_formed and all(rule_matches(q,attempt["policy"],True) for q in rules)
            and any(s["start_ns"] == a and s["end_ns"] == b and s["agent_ok"]
                    for s in attempt["samples"])
            and r["policy_uid"] == policy["uid"] and r["dest_uid"] == target["uid"]
            and r["dest_ip"] == target["ip"] and r["node"] == target["node"]
            and integer(r["realized"]) >= integer(r["revision"]) > 0
            and integer(r["identity"]) > 0 and integer(r["endpoint"]) > 0
            and policy["creation_ns"][1] <= a):
            key = (r["identity"], r["endpoint"], alias(r["cep_uid"], "U"),
                   r["revision"], r["realized"], alias(r["rule_set"], "L"),
                   alias(r["agent_uid"], "U"))
            samples.append((a, b, key))
    return samples


def rule_proof(e, policy, samples, p):
    if (not policy or e["time_ns"] < policy["creation_ns"][1] or e["reason"] != "POLICY_DENIED"
            or e["direction"] != "INGRESS"):
        return None
    labels = e["denied_rules"]
    if (e["conflicting_direction"] is not False or len(labels) > 1
            or any(not rule_matches(q, p, False) for q in labels)):
        return None
    if e["policy_uid"] is not None:
        if e["policy_uid"] == policy["uid"] and labels and rule_matches(labels[0], p, True):
            return {"method": "direct"}
        return None
    if any(q["tagged_uid"] for q in labels):
        return None
    when = e["time_ns"]
    for a, b, key in samples:
        if b > when or e["identity"] != key[0] or e.get("endpoint") not in (None, key[1]):
            continue
        for c, d, other in samples:
            if c >= when and b < c and key == other:
                return dict(method="independent", brackets_ns=[[a, b], [c, d]],
                            repository_revision=key[3], realized_revision=key[4])
    return None


def match(attempt, ids, policy, t0, probes):
    """Une sonde reçoit au plus une preuve. Un événement ne confirme jamais deux sondes."""
    target, client = ids["target"], ids["client"]
    samples = realized_samples(attempt, policy, target)
    events, fingerprints, denials, forwards = set(), set(), {}, {}
    observations = collections.Counter()
    by_port = collections.defaultdict(list)
    for p in probes:
        by_port[p["source_port"]].append(p)
    for e in attempt["events"]:
        eid = alias(e["event_id"], "H")
        time = integer(e["time_ns"])
        fp = tuple(e[k] for k in ("time_ns", "source_ip", "dest_ip", "source_port",
                                  "dest_port", "protocol", "verdict", "direction", "node"))
        must(eid not in events and fp not in fingerprints, "événement Hubble dupliqué")
        events.add(eid)
        fingerprints.add(fp)
        if not (t0[1] < time <= t0[0] + 60 * NS):
            continue
        if not (e["node"] == target["node"] and e["protocol"] == "TCP"
                and e["source_uid"] == client["uid"] and e["dest_uid"] == target["uid"]
                and e["source_ip"] == client["ip"] and e["dest_ip"] == target["ip"]
                and integer(e["dest_port"]) == 8080 and 0 < integer(e["source_port"]) <= 65535):
            observations["outside_scope"] += 1
            continue
        drop = e["verdict"] == "DROPPED"
        observations["dropped"] += int(drop)
        if e["ambiguous"] is not False:
            observations["ambiguous"] += 1
            continue
        if drop:
            proof = rule_proof(e, policy, samples, attempt["policy"])
            if not proof:
                observations["unattributed_drop"] += 1
                continue
        elif e["verdict"] != "FORWARDED":
            continue
        else:
            proof = {"method": "forwarded"}
        possible = [p for p in by_port[e["source_port"]]
                    if ((start_max(p) <= time <= end_min(p) and lost(p)) if drop else
                        (p["start_utc_ns"] <= time <= p["end_utc_ns"] and success(p)))]
        if len(possible) != 1:
            observations["unpaired"] += 1
            continue
        row = possible[0]
        dest = denials if drop else forwards
        match_id = row["event_id"]
        if match_id not in dest:
            dest[match_id] = dict(probe=match_id, event=eid, time_ns=time,
                                  elapsed_ns=[time - t0[1], time - t0[0]], **proof)
    return denials, forwards, dict(events=len(events), realized_samples=len(samples),
                                  denied_probes=len(denials), forwarded_probes=len(forwards),
                                  dropped=observations.pop("dropped", 0), **observations)


def start_max(p):
    return p["start_utc_ns"] + p["utc_resolution_ns"]


def timed(p, t0):
    return dict(probe=p["event_id"], elapsed_ns=[end_min(p) - t0[1], end(p) - t0[0]])


def evaluate(a, slot):
    ids = identities(a, slot)
    groups, clock = clocks_and_probes(a, ids)
    out = dict(id=a["id"], stage=a["stage"], trial=a["trial"], arm=slot["arm"],
               placement=slot["placement"], clock=clock,
               probes={f:probe_info(rows) for f, rows in groups.items()},
               t0=a["t0"], status="invalid", p2=None, causal=None,
               first_loss=None, loss_confirmation=None, attribution=None,
               first_attributed_failure=None, recovery=None, policy=None, removal_ns=None)
    arm = slot["arm"]
    out["observations"] = inventory(a)
    if a["t0"] is None:
        # Arrêt documenté avant le déclenchement. Ne pas accepter l'exception comme preuve.
        must(clock["samples"] and (not clock["same_clock"] or clock["span_ns"] > LIMIT)
             and a["after_ns"] is None and a["stop_ns"] is None and a["policy"] is None
             and a["deletion"] is None and not a["events"] and not a["realizations"],
             "arrêt avant déclenchement non démontré par les mesures d’horloge")
        out["source"] = source(a, arm, None)
        out["reason"] = "clock_id_mismatch" if not clock["same_clock"] else "clock_span_exceeded"
        return out
    must(clock["valid"], "horloges incompatibles avec une observation valide")
    t0 = interval(a["t0"])
    must(t0[0] + 60 * NS > t0[1] and integer(a["stop_ns"]) >= integer(a["after_ns"]) >= t0[1] + 60 * NS,
         "suivi de soixante secondes non établi")
    base, exposure, info = windows(groups, t0)
    out.update(baseline=base, window=info)
    gaps = [k for k in FLOWS if not info[k]["coverage"]]
    errors = [k for k in FLOWS[1:] if info[k]["errors"]]
    target = exposure["target"]
    src = source(a, arm, t0)
    policy, removal = lifecycle(a, ids, src, t0)
    out["continuity"] = continuity(a, ids, src, policy, removal)
    out.update(source=src, policy=policy, removal_ns=removal, control_errors=errors, gaps=gaps)
    denials, forwards, traffic = match(a, ids, policy, t0, target)
    out["network"] = traffic
    out["applied_by_ns"] = min((m["time_ns"] for m in denials.values()), default=None)
    if arm == "control":
        must(policy is None and removal is None, "témoin soumis à une politique")
        p2 = ("UNKNOWN" if not target else "INCOMPLETE_CONTROL" if gaps
              else "CONTROL_DISRUPTED" if errors or info["target"]["errors"] else "CONTROL_OK")
        paired = [forwards[p["event_id"]] for p in target if p["event_id"] in forwards]
        ok = (p2 == "CONTROL_OK" and len(paired) >= 5 and not traffic["dropped"]
              and not traffic.get("ambiguous"))
        return dict(out, p2=p2, causal="control", status="ok" if ok else "failed",
                    transmissions=paired[:5])
    first = next((p for p in target if lost(p)), None)
    if first:
        out["first_loss"] = timed(first, t0)
    losses = streak(target, lost)
    if losses:
        out["loss_confirmation"] = dict(probes=[p["event_id"] for p in losses],
                                        first=timed(losses[0], t0), fifth=timed(losses[-1], t0))
    p2 = ("UNKNOWN" if not target else "INCOMPLETE_OBSERVATION" if gaps
          else "TARGET_UNAVAILABLE" if "target_health" in errors
          else "CONTROL_DISRUPTED" if errors else "NO_STABLE_LOSS_BY_HORIZON"
          if not losses else "REACHABILITY_LOSS")
    if p2 == "REACHABILITY_LOSS":
        matched = lambda p: p["event_id"] in denials
        valid = [p for p in target if matched(p)]
        if valid:
            out["first_attributed_failure"] = timed(valid[0], t0)
        series = streak(target, matched)
        if series:
            events = [denials[p["event_id"]] for p in series]
            must(unique([e["event"] for e in events]), "verdict réutilisé")
            p2 = "POLICY_BLOCK_OBSERVED"
            out["attribution"] = dict(policy_uid=policy["uid"], pairs=events,
                                      first=timed(series[0], t0), fifth=timed(series[-1], t0))
    if removal is not None:
        out["recovery"] = recover(groups, removal)
    ok = p2 == "POLICY_BLOCK_OBSERVED" and removal is not None and all(out["recovery"].values())
    censored = (p2 == "NO_STABLE_LOSS_BY_HORIZON" and traffic["events"] > 0
                and (policy is None or removal is not None and traffic["denied_probes"] > 0))
    return dict(out, p2=p2, causal="confirmed" if out["attribution"] else "indeterminate",
                status="ok" if ok else "censored" if censored else "failed")


def public_observations(result):
    def hit(x):
        return dict(event_id=x["probe"], elapsed_ns=x["elapsed_ns"]) if x else None
    def series(seq):
        if not seq:
            return None
        pairs = seq.get("pairs", [])
        return dict(first=hit(seq["first"]), confirmed=hit(seq["fifth"]),
                    events=[q["probe"] for q in pairs] if pairs else seq["probes"],
                    verdicts=[q["event"] for q in pairs], methods=[q["method"] for q in pairs])
    restored = result["recovery"]
    return dict(first_loss=hit(result["first_loss"]),
                first_attributed_failure=hit(result["first_attributed_failure"]),
                confirmation=series(result["loss_confirmation"]),
                attribution=series(result["attribution"]), applied_by_ns=result["applied_by_ns"],
                recovery={k:dict(event_id=v["probes"][-1], elapsed_ns=v["elapsed_ns"]) if v else None
                          for k, v in restored.items()} if restored else None)


def compare(result, private):
    """Le verdict antérieur ne décide jamais de l’admissibilité des observations."""
    valid = result["status"] != "invalid"
    must(private["replayed"] is valid and all(result[k] == private[k] for k in ("status","p2","causal")),
         "désaccord entre preuves et verdict privé")
    if not valid:
        must(private["error_type"] == "ValueError", "exception de contrôle d’horloge non retrouvée")
    if valid:
        must(fingerprint(private["observations"]) == fingerprint(public_observations(result)),
             "désaccord sur les événements et les délais du verdict privé")
        visibility = private["visibility"]
        must(visibility["samples"] == result["continuity"]["samples"]
             and visibility["dropped"] == result["network"]["dropped"],
             "désaccord sur les observations réseau")
        if result["arm"] == "control":
            must(visibility["forwarded_probes"] == result["network"]["forwarded_probes"],
                 "transmissions non reproduites")
    if result["status"] == "ok":
        must(private["problems"] == [], "anomalie privée non résolue")
    result["private_match"] = True


CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
PARENT_OBSERVATION = "2c07058ba4ffc7b061a038de10b7861160c7011b8e94de8d35847ad850351369"


def fingerprint(item):
    return hashlib.sha256(json.dumps(item, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def validate_origin(a, index, prior):
    """Le seul objet historique sans filiation explicite est l'incident 01 déjà publié."""
    ident = alias(a["id"], "A")
    must(ident == f"A{index:06d}", "ordre des alias de tentative")
    if "origin" not in a:
        must(index == 1 and fingerprint(a) == PARENT_OBSERVATION,
             "observation historique altérée ou provenance manquante")
        return
    origin = a["origin"]
    must(origin["campaign"] == CAMPAIGN and origin["version"] == "2.3-kind" and
         origin["stage"] == a["stage"] and integer(origin["trial"]) == a["trial"] and
         origin["retry_of"] == prior, "origine, phase ou reprise non conforme")


def positive(result):
    """Les champs viennent des observations rejouées puis du rapprochement avec le verdict natif."""
    if (not result or result["stage"] != "pilot" or result["trial"] != 1
            or result["arm"] != "quarantine" or result["status"] != "ok"
            or result["p2"] != "POLICY_BLOCK_OBSERVED" or result["causal"] != "confirmed"
            or result["private_match"] is not True):
        return False
    series = (result.get("attribution") or {}).get("pairs", [])
    restored = result.get("recovery") or {}
    return bool(result.get("removal_ns") and len(series) == 5
                and unique([pair["event"] for pair in series])
                and all(pair["method"] in ("direct", "independent") for pair in series)
                and set(restored) == set(FLOWS) and all(restored.values()))


def negative(result):
    return bool(result and result["stage"] == "pilot" and result["trial"] == 4
                and result["arm"] == "control" and result["status"] == "ok"
                and result["p2"] == "CONTROL_OK" and result["causal"] == "control"
                and result["private_match"] is True and len(result.get("transmissions", [])) >= 5
                and not result["network"]["dropped"])


def reconcile(supplied, attempts):
    """Même contrôle séquentiel pour le rejeu public, la revue du journal et l'export privé."""
    plan = slots()
    must(plan == supplied and all(type(r[k]) is int for k in ("trial", "block") for r in supplied),
         "le plan diffère des quarante emplacements P2")
    results, seen, prior, fingerprints = [], set(), {}, set()
    accepted = {"pilot": {}, "main": {}}
    expected = {"pilot": (1, 4), "main": tuple(range(1, 41))}
    def available():
        return positive(accepted["pilot"].get(1)) and negative(accepted["pilot"].get(4))
    for index,a in enumerate(attempts,1):
        ident, stage, n = alias(a["id"], "A"), a["stage"], integer(a["trial"])
        must(ident not in seen and stage in expected and n in expected[stage]
             and n not in accepted[stage], "essai dupliqué ou hors plan")
        validate_origin(a, index, prior.get((stage,n)))
        prior[stage,n] = ident
        trace = fingerprint({k:v for k,v in a.items() if k not in ("id","origin","private")})
        must(trace not in fingerprints, "trace de tentative réutilisée")
        fingerprints.add(trace)
        seen.add(ident)
        if stage == "main":
            must(available(), "essai principal sans les deux pilotes qualifiés")
            must(n == len(accepted["main"]) + 1, "ordre des essais principaux incorrect")
        elif n == 4:
            must(positive(accepted["pilot"].get(1)),
                 "témoin pilote sans pilote positif qualifié")
        result = evaluate(a, plan[n - 1])
        compare(result, a["private"])
        results.append(result)
        if result["status"] != "invalid":
            accepted[stage][n] = result
    summary = dict(available=available(), private_matches=len(results))
    for stage, required in expected.items():
        done = accepted[stage]
        start = [r for r in results if r["stage"] == stage]
        summary[stage] = dict(planned=len(required), attempts=len(start),
            counts=dict(collections.Counter(r["status"] for r in start)),
            completed=len(done), remaining=[i for i in required if i not in done],
            confirmed=sum(r["causal"] == "confirmed" for r in done.values()),
            arms=dict(collections.Counter(r["arm"] for r in done.values())))
    missing = [dict(stage="main", **plan[i - 1]) for i in summary["main"]["remaining"]]
    return results, summary, missing


def summarize(src):
    return reconcile(list(records(src / "plan.jsonl")), records(src / "attempts.jsonl"))


def brief(r):
    row = {k:r[k] for k in ("id","stage","trial","arm","placement","status","p2","causal","private_match")}
    row.update(reason=r.get("reason"), clock_span_ns=r["clock"]["span_ns"],
               clock_limit_ns=LIMIT, clock_valid=r["clock"]["valid"],
               source_reads=r["source"]["reads"], revoked=r["source"]["revoked"])
    row.update({f:r["probes"][f]["n"] for f in FLOWS})
    row.update(denials=None if r["t0"] is None else r["network"]["denied_probes"],
               forwards=r.get("network",{}).get("forwarded_probes"),
               restored=all(r["recovery"].values()) if r["recovery"] else None)
    return row


def write_csv(dest, name, columns, rows):
    with (dest / name).open("x", encoding="utf-8", newline="") as fp:
        doc = csv.DictWriter(fp, fieldnames=columns, lineterminator="\n")
        doc.writeheader()
        doc.writerows(rows)


def run(src, dest):
    must(not src.is_symlink() and not dest.is_symlink() and src.resolve() not in dest.resolve().parents
         and not dest.exists(), "répertoire neuf hors des entrées requis")
    results, summary, missing = summarize(src)
    dest.mkdir(mode=0o700)
    with (dest / "summary.json").open("x", encoding="utf-8") as file:
        json.dump(summary, file, sort_keys=True, indent=2)
        file.write("\n")
    with (dest / "proofs.jsonl").open("x", encoding="utf-8") as file:
        for row in results:
            file.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    cols = ("id","stage","trial","arm","placement","status","p2","causal","private_match",
            "reason","clock_span_ns","clock_limit_ns","clock_valid","source_reads","revoked",
            *FLOWS,"denials","forwards","restored")
    write_csv(dest, "attempts.csv", cols, map(brief, results))
    write_csv(dest, "missing.csv", ("stage","experiment","trial","block","arm","placement"), missing)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    try:
        run(args.export, args.out)
    except Invalid as exc:
        print("P2 refusé —", exc, file=sys.stderr)
        return 3
    except (OSError, KeyError, TypeError, ValueError, IndexError, AttributeError, ArithmeticError, RecursionError):
        print("P2 refusé — entrée ou destination incorrecte.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
