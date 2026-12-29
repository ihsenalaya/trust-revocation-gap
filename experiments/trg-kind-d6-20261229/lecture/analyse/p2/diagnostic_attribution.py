#!/usr/bin/env python3
"""Audit complémentaire du pilote P2 inter-nœuds 01, exclusivement sur les pièces publiées."""
import argparse
import csv
from collections import Counter, defaultdict
from decimal import Decimal
import io
import json
from pathlib import Path
import re
import sys


S = 1_000_000_000
MS = 1_000_000
FLOWS = ("target","witness","target_health","witness_health")
NAMES = dict(target="Cible distante", witness="Serveur témoin", target_health="Santé locale de la cible",
             witness_health="Santé locale du témoin")
CODES = ("OK","PROBE_ERROR","HTTP_ERROR","IDENTITY_ERROR","REFUSED","TIMEOUT","TARGET_UNAVAILABLE")
LOSSES = {"TIMEOUT","REFUSED"}
FLAGS = ("endpoint_pod_field","endpoint_ready","cep_id_matches","ip_matches","identity_matches",
         "both_enabled","verified")


class Invalid(ValueError):
    """Le texte des erreurs est constant. Ne jamais exposer de valeur brute."""


def need(ok, issue):
    if not ok:
        raise Invalid(issue)


def num(value):
    need(type(value) is int, "mesure entière absente")
    return value


def token(x, prefix):
    need(isinstance(x,str) and re.fullmatch(prefix + r"[0-9]{6}", x), "alias invalide")
    return x


def pair(x):
    need(type(x) is list and len(x) == 2 and num(x[0]) <= num(x[1]), "intervalle invalide")
    return x


def read(path):
    need(path.is_file() and not path.is_symlink(), "pièce requise absente")
    return path.read_text(encoding="utf-8")


def objects(pairs):
    need(len(dict(pairs)) == len(pairs), "clé dupliquée")
    return dict(pairs)


def load(src):
    plan = [json.loads(s,object_pairs_hook=objects) for s in read(src/"plan.jsonl").splitlines()]
    need(len(plan)==40 and plan[0] == dict(trial=1,block=1,arm="quarantine",placement="inter",
         experiment="P2"), "pilote inter-nœuds hors plan")
    history, pilot = [json.loads(s,object_pairs_hook=objects)
                      for s in read(src/"attempts.jsonl").splitlines()]
    source = src.parent/"p2-admission"/"realizations.csv"
    reader = csv.DictReader(io.StringIO(read(source)), strict=True)
    need(reader.fieldnames == ["index","rules","matching_rules",*FLAGS,"id","start_ns","end_ns"],
         "colonnes de réalisation")
    evidence = []
    for row in reader:
        need(None not in row, "colonne de réalisation inattendue")
        evidence.append({k:token(v,"A") if k=="id" else int(v) for k,v in row.items()})
    return history, pilot, evidence


def span(a):
    offsets = [num(a["epoch"]["utc_ns"]) - num(a["epoch"]["mono_ns"])]
    for p in a["probes"]:
        need(p["clock_id"] == a["clock_id"], "identité d’horloge")
        offsets.append(num(p["start_utc_ns"]) - num(p["start_mono_ns"]))
    return max(offsets) - min(offsets)


def origin(history, a):
    need(history["id"] == "A000001" and history["stage"] == "pilot" and history["trial"] == 1
         and history["private"]["status"] == "invalid" and history["t0"] is None
         and span(history) > 5*MS and not history["source"]["revoke"], "incident historique")
    need(a["id"] == "A000002" and a["stage"] == "pilot" and num(a["trial"]) == 1
         and a["origin"] == dict(stage="pilot",trial=1,version="2.3-kind",retry_of=history["id"],
         campaign="trg-kind-20261228t1329z-3b4e2d1"), "origine du pilote")
    ids = a["identities"]
    need(ids == a["identities_after"] == a["identities_final"]
         and ids["client"]["node"] != ids["target"]["node"] == ids["witness"]["node"]
         and all(len({ids[k][f] for k in ("client","target","witness")})==3 for f in ("ip","uid")),
         "identités ou trajet altérés")
    need(span(a) <= 5*MS, "continuité de l’horloge")
    return dict(id=a["id"], stage="pilot", trial=1, placement="inter", prior_invalid=history["id"],
                historical_span_ns=span(history),clock_span_ns=span(a))


def delta(bounds, reference):
    return [bounds[0]-reference[1],bounds[1]-reference[0]]


def observation_bounds(p):
    t, u = p["end_utc_ns"],p["utc_resolution_ns"]
    return [t-u,t+u]


def chain(a):
    lo, hi = pair(a["t0"])
    src = a["source"]
    first, post, get = src["before"],src["revoke"],src["after"]
    need(len({x["event_id"] for x in src["reads"]+[post]}) == len(src["reads"])+1
         and first in src["reads"] and get in src["reads"] and first["end_ns"] < lo
         and [post["start_ns"],post["end_ns"]] == [lo,hi]
         and lo <= num(post["issued_ns"])+999 and post["issued_ns"] <= post["committed_ns"] <= hi
         and first["state"] == "trusted" and post["state"] == get["state"] == "revoked"
         and first["version"]+1 == post["version"] == get["version"]
         and first["payload"] != post["payload"] == get["payload"]
         and all(x["subject"] == src["subject"] for x in src["reads"]+[post]),
         "mutation ou lecture non recoupée")
    revoked = [r for r in src["reads"] if r["state"]=="revoked"]
    need(get == min(revoked,key=lambda r:r["start_ns"])
         and all(x["state"] in ("trusted","revoked") and x["payload"] ==
                 (first if x["state"]=="trusted" else post)["payload"] for x in src["reads"]),
         "première lecture ou version contradictoire")
    policy = a["policy"]
    uid, link = policy["uid"], policy["chain"]
    label, request = pair(policy["label_ns"]), pair(policy["post_ns"])
    creation = pair(policy["creation_ns"])
    second = num(policy["created_second_ns"])
    need(creation == [max(request[0],second),min(request[1],second+S-1)]
         and hi <= get["start_ns"] <= get["end_ns"] <= policy["decision_ns"] <= label[0]
         and label[1] <= request[0] and request[1] <= a["after_ns"]
         and link["collector_end_mono_ns"] <= link["decision_mono_ns"] <= pair(link["label_mono_ns"])[0]
         and link["label_mono_ns"][1] <= pair(link["post_mono_ns"])[0], "chronologie de création")
    need(link["request_id"] == get["request_id"] and link["request_id"]
         and link["ata_uid"] == src["ata_uid"] == a["ata"]["before"]["uid"] == a["ata"]["after"]["uid"]
         and a["ata"]["before"]["state"] == "TRUSTED" and link["state"] == a["ata"]["after"]["state"] == "REVOKED"
         and link["action"] == a["ata"]["after"]["action"] == "quarantine"
         and all(policy[k] is True for k in ("source_chain","selector_matches","post_ok")),
         "lecture, décision ou sélection non reliée")
    need(policy["prior"] == policy["competing"] == [] and policy["selected"] == [a["identities"]["target"]["uid"]]
         and a["policy_scope"] == dict(prior=[],competing=[],after=[uid],final=[])
         and sorted(policy["types"]) == ["Egress","Ingress"] and not policy["ingress"] and not policy["egress"]
         and policy["watch_added"] == policy["watch_deleted"] == [uid]
         and all(a["watches"][k]["contiguous"] and a["watches"][k]["through_ns"] >= a["stop_ns"]
                 for k in ("pods","ata","policies","cnp","ccnp")), "règle ou surveillance incohérente")
    d = a["deletion"]
    removal = pair([d["start_ns"],d["end_ns"]])
    need(d["precondition_uid"] == d["uid"] == uid and d["precondition_rv"] == policy["rv"]
         and hi+60*S <= a["after_ns"] <= removal[0] and removal[1]+15*S <= a["stop_ns"],
         "retrait prématuré ou non relié")
    return dict(source_reads=len(src["reads"]), reads_revoked=len(revoked),
                reads_trusted=len(src["reads"])-len(revoked), policy_uid=token(uid,"U"),
                selected_uid=token(policy["selected"][0],"U"), creation_ns=creation,
                removal_ns=removal, read_ns=[get["start_ns"],get["end_ns"]])


def five(seq, states):
    for i in range(len(seq)-4):
        rows = seq[i:i+5]
        if all(r["status"] in states for r in rows) and all(
            y["seq"] == x["seq"]+1 and 0 < y["start_mono_ns"]-x["start_mono_ns"] <= 500*MS
            for x,y in zip(rows,rows[1:])):
            return rows
    return []


def during(p, base, duration):
    return (p["start_utc_ns"] - p["utc_resolution_ns"] > base[1]
            and observation_bounds(p)[1] <= base[0]+duration)


def streams(a, removal):
    bins = {k:[] for k in FLOWS}
    seen, grid = set(),{}
    t0 = a["t0"]
    for p in a["probes"]:
        eid = token(p["event_id"],"E")
        flow = p["flow"]
        need(eid not in seen and flow in bins, "sonde dupliquée ou flux incorrect")
        seen.add(eid)
        local = flow.endswith("_health")
        to = a["identities"][flow.split("_")[0]]
        actor = to if local else a["identities"]["client"]
        need(p["observer_uid"] == actor["uid"] and p["node"] == actor["node"]
             and p["source_ip"] == ("loopback" if local else actor["ip"])
             and p["dest_uid"] == to["uid"] and p["dest_ip"] == ("loopback" if local else to["ip"])
             and p["dest_port"] == 8080 and 0 < num(p["source_port"]) <= 65535
             and p["timeout_ns"] == 180*MS and p["status"] in CODES and CODES.index(p["status"]) == p["rc"]
             and (p["status"]=="OK") == (p["error"] is None)
             and (p["status"]!="OK" or (p["response_uid"]==to["uid"] and p["http"]==200)),
             "identité ou statut de sonde")
        start = num(p["start_mono_ns"])
        due = start-num(p["scheduling_lag_ns"])-250*MS*num(p["seq"])
        wall = num(p["end_utc_ns"])-num(p["start_utc_ns"])
        elapsed = num(p["end_mono_ns"])-start
        need(grid.setdefault(actor["uid"],due) == due and num(p["utc_resolution_ns"]) > 0
             and min(wall,elapsed)>=0 and abs(wall-elapsed)<=5*MS, "durée ou grille de sonde")
        bins[flow].append(p)
    flows, exposure, recoveries = [], {}, {}
    for key,seq in bins.items():
        seq.sort(key=lambda p:p["seq"])
        need(all(p["seq"] < q["seq"] and p["end_mono_ns"] <= q["start_mono_ns"]
                 for p,q in zip(seq,seq[1:])), "ordre des mesures")
        baseline = [p for p in seq if observation_bounds(p)[1]<t0[0]][-5:]
        window = [p for p in seq if during(p,t0,60*S)]
        post = [p for p in seq if during(p,removal,15*S)]
        restored = five(post, {"OK"})
        need(five(baseline,{"OK"}) and t0[1]-observation_bounds(baseline[-1])[0]<=500*MS,
             "cinq succès initiaux absents")
        need(window and window[0]["start_utc_ns"]+window[0]["utc_resolution_ns"]-t0[0]<=500*MS
             and t0[0]+60*S-observation_bounds(window[-1])[0]<=500*MS and all(
                 p["seq"]+1==q["seq"] and q["start_mono_ns"]-p["start_mono_ns"]<=500*MS
                 for p,q in zip(window,window[1:])), "couverture incomplète")
        counts = Counter(p["status"] for p in window)
        need(restored and (key=="target" or counts["OK"]==len(window)), "témoin ou restauration")
        elapsed = delta(observation_bounds(restored[-1]),removal)
        recoveries[key] = dict(event_id=restored[-1]["event_id"],elapsed_ns=elapsed)
        flows.append(dict(flow=key, total=len(seq), baseline_ok=len(baseline), n=len(window),
                     **{k:counts[k] for k in CODES},
                     cpu_ns=sum(num(p["cpu_ns"]) for p in window), post_n=len(post),
                     post_ok=sum(p["status"]=="OK" for p in post),
                     post_timeout=sum(p["status"]=="TIMEOUT" for p in post),
                     recovery_fifth=restored[-1]["event_id"],
                     restored_low_ns=elapsed[0],restored_high_ns=elapsed[1]))
        exposure[key] = window
    return bins["target"],exposure["target"],flows,recoveries


def samples(a, evidence):
    obs = a["observation_counts"]
    need(len(evidence)==len(a["samples"])==obs["samples"]==obs["realization_rejected"]
         and obs["realized"]==0 and a["realizations"]==[] and a["agent_unchanged"] is True,
         "population des réalisations")
    rows = []
    for i,(r,s) in enumerate(zip(evidence,a["samples"])):
        need(r["index"]==i and r["id"]==a["id"] and s["agent_ok"] is True and s["errors"]==0
             and r["start_ns"]==s["start_ns"]<=s["end_ns"]==r["end_ns"]
             and s["end_ns"]<=s["hubble_end_ns"] and (not i or s["start_ns"]>rows[-1]["end_ns"])
             and all(r[k] in (0,1) for k in FLAGS) and not r["verified"]
             and 0<=r["matching_rules"]<=r["rules"], "réalisation non reliée à l’échantillon")
        # Premier contrôle bloquant seulement. Le champ Pod peut aussi manquer quand le dépôt est vide.
        if r["rules"]==0:
            failure = "depot_vide"
        elif r["matching_rules"] != r["rules"]:
            failure = "regles_non_concordantes"
        elif not r["endpoint_pod_field"]:
            failure = "nom_pod_absent"
        else:
            need(not all(r[k] for k in FLAGS[:-1]), "échantillon déclaré rejeté sans obstacle exporté")
            failure = "autre_controle"
        phase = ("avant" if r["end_ns"]<a["t0"][0] else
                 "apres_retrait" if r["start_ns"]>a["deletion"]["end_ns"] else "suivi")
        rows.append(dict(r, phase=phase, first_failure=failure, flows=s["flows"]))
    return rows,dict(Counter(x["first_failure"] for x in rows))


def packets(a, probes, window):
    lo,hi = a["t0"]
    finish = lo+60*S
    src,dst = a["identities"]["client"],a["identities"]["target"]
    seen = set()
    fingerprints = set()
    candidates = defaultdict(list)
    for p in probes:
        candidates[p["source_port"]].append(p)
    inside = {p["event_id"] for p in window}
    hits = defaultdict(list)
    denied, other, forwards, unmatched = [],0,0,0
    for e in sorted(a["events"], key=lambda x:num(x["time_ns"])):
        key = token(e["event_id"],"H")
        t = num(e["time_ns"])
        fp = (t,e["source_port"],e["direction"],e["verdict"])
        need(key not in seen and fp not in fingerprints, "paquet dupliqué")
        seen.add(key)
        fingerprints.add(fp)
        need(e["protocol"]=="TCP" and e["source_ip"]==src["ip"] and e["dest_ip"]==dst["ip"]
             and e["source_uid"]==src["uid"] and e["dest_uid"]==dst["uid"] and e["node"]==dst["node"]
             and 0<num(e["source_port"])<=65535 and e["dest_port"]==8080, "trajet du paquet")
        if not (hi < t <= finish):
            other += int(e["verdict"]=="DROPPED")
            continue
        if e["verdict"]=="FORWARDED":
            forwards += 1
            continue
        need(e["verdict"]=="DROPPED" and e["reason"]=="POLICY_DENIED" and e["direction"]=="INGRESS"
             and not e["ambiguous"] and not e["conflicting_direction"]
             and t>=a["policy"]["creation_ns"][1], "rejet non compatible")
        need(e["policy_uid"] is None and e["denied_rules"]==[], "preuve directe à réexaminer")
        denied.append(e)
        # Rapprochement temporel descriptif. Il n'identifie jamais une règle.
        possible = [p for p in candidates[e["source_port"]] if
                    p["start_utc_ns"]+p["utc_resolution_ns"]<=t<=observation_bounds(p)[0]]
        need(len(possible)<=1, "plusieurs connexions correspondent au même événement")
        if not possible:
            unmatched += 1
        else:
            hits[possible[0]["event_id"]].append(key)
    obs = a["observation_counts"]
    need(denied and obs["events"] == len(seen) == obs["flows"] == sum(s["flows"] for s in a["samples"])
         and all(obs[k]==0 for k in ("duplicates","packet_rejected","unsupported","uuid_conflicts")),
         "couverture des paquets")
    rows = []
    for p in probes:
        key = p["event_id"]
        ids = hits[key]
        overlaps = p["start_utc_ns"]-p["utc_resolution_ns"] <= finish < observation_bounds(p)[1]
        rows.append(dict(probe=key,seq=p["seq"],status=p["status"],complete_60s=int(key in inside),
                         crosses_horizon=int(overlaps),start_after_t0_ns=p["start_utc_ns"]-lo,
                         end_after_t0_ns=p["end_utc_ns"]-lo, compatible_drops=len(ids),
                         events=" ".join(ids)))
    complete = [r for r in rows if r["complete_60s"]]
    lost = [r for r in complete if r["status"] in LOSSES]
    net = dict(events_total=len(seen), forward_in_window=forwards, denied_in_window=len(denied),
               dropped_outside=other, denied_without_rule_uid=sum(e["policy_uid"] is None for e in denied),
               packet_explicit_pod_uids=sum(e["source_uid_explicit"] or e["dest_uid_explicit"] for e in denied),
               unpaired_events=unmatched, matching_full_losses=sum(r["compatible_drops"] for r in lost),
               matching_full_successes=sum(r["compatible_drops"] for r in complete if r["status"]=="OK"),
               matching_boundary=sum(r["compatible_drops"] for r in rows if r["crosses_horizon"]),
               probes_with_drops=sum(bool(r["compatible_drops"]) for r in lost),
               drops_per_loss=dict(sorted(Counter(r["compatible_drops"] for r in lost).items())),
               first_drop_ns=denied[0]["time_ns"], rule_attributions=0)
    need(net["matching_boundary"]+net["matching_full_losses"]+net["matching_full_successes"]+
         unmatched == len(denied), "paquets non ventilés")
    return rows, net


def timeline(a, chain_data, net, window, restored):
    t0, removal = a["t0"], chain_data["removal_ns"]
    first = next(p for p in window if p["status"] in LOSSES)
    run = five(window, LOSSES)
    need(run, "aucune série de cinq pertes")
    last_ok = next(p for p in reversed(window) if p["status"]=="OK" and p["seq"]<first["seq"])
    obs = a["private"]["observations"]
    def hit(p):
        return dict(event_id=p["event_id"],elapsed_ns=delta(observation_bounds(p), t0))
    need(obs["first_loss"]==hit(first) and obs["confirmation"]["first"]==hit(run[0])
         and obs["confirmation"]["confirmed"]==hit(run[-1])
         and obs["confirmation"]["events"]==[p["event_id"] for p in run] and obs["recovery"]==restored
         and all(obs[k] is None for k in ("applied_by_ns","attribution","first_attributed_failure")),
         "désaccord sur les séries observées")
    rows = []
    def add(key, bounds, ref="t0", elapsed=None):
        low, high = elapsed if elapsed is not None else delta(bounds,t0)
        rows.append(dict(event=key,reference=ref,low_ns=low,high_ns=high))
    policy = a["policy"]
    add("revocation",t0,elapsed=[0,0])
    add("lecture_revoquee",chain_data["read_ns"])
    add("decision",[policy["decision_ns"]]*2)
    add("etiquetage",policy["label_ns"])
    add("creation_regle",chain_data["creation_ns"])
    add("dernier_succes_avant_perte",observation_bounds(last_ok))
    add("premier_rejet_hubble",[net["first_drop_ns"]]*2)
    add("premiere_perte",observation_bounds(first))
    add("cinquieme_perte",observation_bounds(run[-1]))
    add("retrait",removal)
    for k in FLOWS:
        add("retour_"+k,None,"retrait",restored[k]["elapsed_ns"])
    return rows


def diagnose(history, pilot, evidence):
    result = origin(history,pilot)
    binding = chain(pilot)
    probes,window,flows,restored = streams(pilot,binding["removal_ns"])
    detail,causes = samples(pilot,evidence)
    probe_table,net = packets(pilot,probes,window)
    times = timeline(pilot,binding,net,window,restored)
    private = pilot["private"]
    vis = private["visibility"]
    need(private["status"]=="failed" and private["p2"]=="REACHABILITY_LOSS"
         and private["causal"]=="indeterminate" and private["problems"]==["no_identifiable_rule"]
         and private["replayed"] is True and vis["dropped"]==net["denied_in_window"]
         and vis["forwarded"]==net["forward_in_window"] and vis["independent_rejected"]==len(detail)
         and vis["samples"]==len(detail) and vis["direct"]==vis["independent"]==vis["independent_valid"]==0,
         "désaccord avec le verdict natif")
    result.update(status="failed",observed="REACHABILITY_LOSS",causal="indeterminate",
                  reason="no_identifiable_rule",verified_realizations=len(pilot["realizations"]),
                  rejected_realizations=len(detail),first_failed_check=causes,
                  source=binding, network=net, flows=flows, chronology=times,
                  longest_loss_run=max_series(window), restoration=restored)
    return result,probe_table,detail


def max_series(window):
    best = current = 0
    for p in window:
        current = current+1 if p["status"] in LOSSES else 0
        best = max(best,current)
    return best


def fr(v,decimals=3):
    return f"{Decimal(v):.{decimals}f}".replace(".",",")


def seconds(row):
    # Arrondir les bornes vers l’extérieur au millième de seconde.
    lo = row["low_ns"] // MS
    hi = -(-row["high_ns"] // MS)
    return fr(Decimal(lo)/1000) + " à " + fr(Decimal(hi)/1000)


def markdown(r, probe_table, detail):
    data = r["flows"]
    target, net, src = data[0],r["network"],r["source"]
    count = r["first_failed_check"]
    timing = {row["event"]: row for row in r["chronology"]}
    crossed = [p for p in probe_table if p["crosses_horizon"] and p["compatible_drops"]]
    lost = next(p for p in probe_table if p["complete_60s"] and p["status"] in LOSSES)
    drops = net["drops_per_loss"]
    zero = [row for row in detail if row["rules"]==0]
    prior = sum(s["phase"]=="avant" for s in zero)
    later = sum(s["phase"]=="apres_retrait" for s in zero)
    matching = sum(s["matching_rules"]==s["rules"]==2 for s in detail)
    need(len(crossed)==1 and len(drops)==1 and net["unpaired_events"]==0
         and net["matching_full_successes"]==0 and net["packet_explicit_pod_uids"]==0
         and set(count)=={"depot_vide","nom_pod_absent"} and matching==count["nom_pod_absent"]
         and prior+later==len(zero) and target["TIMEOUT"]==r["longest_loss_run"]
         and net["probes_with_drops"]==target["TIMEOUT"] and target["REFUSED"]==0,
         "profil de pertes ou d’échantillons à réexaminer")
    lines = [
        "# P2 · Pilote 01 inter-nœuds", "",
        f"**Le client n’a reçu aucune réponse de la cible pendant {r['longest_loss_run']} sondes consécutives. "
        "L’attribution à la règle de quarantaine reste indéterminée.** "
        "Le verdict scientifique `failed` est conservé (`REACHABILITY_LOSS`, `no_identifiable_rule`). "
        "Le pilote 04 et le plan principal restent bloqués.", "",
        f"Le premier essai, interrompu avant révocation avec un écart d’horloge de "
        f"{fr(Decimal(r['historical_span_ns'])/MS,6)} ms, reste invalide. Pour le pilote analysé, "
        f"l’amplitude UTC moins temps monotone atteint {fr(Decimal(r['clock_span_ns'])/MS,6)} ms "
        "sur une limite de 5 ms. Les quatre flux ont chacun cinq succès initiaux.", "",
        "## Chronologie de la perte", "",
        f"Sur {src['source_reads']} lectures de la source, {src['reads_trusted']} rendent le statut de confiance initial "
        f"et {src['reads_revoked']} la révocation. La première lecture révoquée est reliée à la décision, à "
        "l’étiquetage de la seule cible et au POST de création. Le même UID est suivi jusqu’au retrait "
        "avec préconditions d’UID et de version.", "",
        "| Observation | Secondes depuis la révocation |", "|---|---:|"]
    for k,label in (("lecture_revoquee","Premier GET de la version révoquée"),
                    ("decision","Décision du contrôleur"),("etiquetage","Étiquetage de la cible"),
                    ("creation_regle","Création de la règle dans l’API"),
                    ("dernier_succes_avant_perte","Fin du dernier succès avant la perte"),
                    ("premier_rejet_hubble","Premier rejet Hubble dans la fenêtre"),
                    ("premiere_perte","Fin du premier délai expiré"),
                    ("cinquieme_perte","Fin du cinquième délai expiré consécutif"),
                    ("retrait","Retrait de la règle")):
        lines.append(f"| {label} | {seconds(timing[k])} |")
    lines.extend(["", "Les bornes tiennent compte de la durée du POST de révocation et de la précision des mesures. "
        "Elles sont arrondies vers l’extérieur. L’instant d’application effective de la règle reste inconnu.", "",
        "## Flux HTTP et rétablissement", "",
        "| Flux | Succès sur 60 s | Délais expirés | Succès après retrait | Cinquième succès consécutif après retrait (s) |",
        "|---|---:|---:|---:|---:|"])
    for f in data:
        lines.append(f"| {NAMES[f['flow']]} | {f['OK']}/{f['n']} | {f['TIMEOUT']} | "
                     f"{f['post_ok']}/{f['post_n']} | {seconds(timing['retour_'+f['flow']])} |")
    lines.extend(["",
        "Seules les sondes entièrement comprises dans chaque fenêtre sont comptées. "
        f"Les délais expirés représentent {fr(Decimal(100)*target['TIMEOUT']/target['n'],1)} % des requêtes "
        f"vers la cible. La série commence à la séquence {lost['seq']}. Après le retrait, "
        f"le client reçoit {target['post_ok']} réponses de la cible sur {target['post_n']} sondes. Les quatre flux retrouvent cinq succès "
        "consécutifs dans les 15 s.", "",
        "## Pourquoi la règle reste indéterminée", "",
        f"Hubble relève {net['denied_in_window']} rejets entrants `POLICY_DENIED` dans la fenêtre de 60 s. "
        f"Les adresses, les ports, le trajet TCP et les horodatages rattachent {net['matching_full_losses']} "
        f"événements aux {net['probes_with_drops']} sondes en échec, soit {next(iter(drops))} par sonde. "
        f"Les {net['matching_boundary']} autres correspondent à la séquence {crossed[0]['seq']}, "
        f"achevée après 60 s. {net['dropped_outside']} rejets supplémentaires se situent hors fenêtre.", "",
        "**Preuve directe.** Aucun de ces rejets ne porte l’UID de la règle. Les UID des pods sont rapprochés "
        "grâce aux identités surveillées. Hubble ne fournit explicitement ni l’UID du pod source ni celui du destinataire. "
        "La concordance temporelle ne permet pas de désigner la règle.", "",
        f"**Observation indépendante.** Les {len(detail)} échantillons de réalisation sont rejetés. "
        f"Le dépôt est vide dans {len(zero)} cas ({prior} avant la révocation, {later} après le retrait). "
        f"Les {matching} autres contiennent chacun deux règles concordantes, mais le champ donnant le nom du pod "
        "manque dans l’endpoint Cilium. Aucune paire de réalisations validées n’encadre un rejet. "
        "La série exigée de cinq rejets consécutifs attribués ne peut donc pas être établie.", "",
        "Le détail des obstacles provient du relevé privé complémentaire `realizations.csv`, relié aux "
        "échantillons par tentative, index et bornes de temps. Chaque échantillon compte une fois, au premier "
        "contrôle bloquant. La copie pseudonymisée ne permet pas de reconstruire indépendamment l’UID absent. "
        "Le rétablissement après retrait ne remplace pas cette preuve.", ""])
    return "\n".join(lines)


def csv_text(rows):
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out,fieldnames=tuple(rows[0]),lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def render(history, pilot, evidence):
    r,probe_table,detail = diagnose(history,pilot,evidence)
    return {"diagnostic.md": markdown(r,probe_table,detail),
            "diagnostic.json": json.dumps(r,ensure_ascii=False,indent=2,allow_nan=False)+"\n",
            "flux.csv": csv_text(r["flows"]), "chronologie.csv": csv_text(r["chronology"]),
            "sondes-cible.csv": csv_text(probe_table), "echantillons.csv": csv_text(detail)}


def run(src,dest):
    need(not dest.is_symlink() and not dest.exists() and not src.is_symlink()
         and src.parent.resolve() not in dest.resolve().parents, "sortie neuve hors export requise")
    result = render(*load(src))
    dest.mkdir(mode=0o700)
    for name,value in result.items():
        with (dest/name).open("x", encoding="utf-8", newline="\n") as f:
            f.write(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        run(args.export,args.destination)
    except Invalid as exc:
        print("Audit P2 refusé —",exc,file=sys.stderr)
        return 3
    except (OSError,ValueError,TypeError,KeyError,IndexError,ArithmeticError,AttributeError,
            StopIteration,csv.Error,RecursionError):
        print("Audit P2 refusé — données ou destination non conformes.",file=sys.stderr)
        return 3
    return 0


if __name__=="__main__":
    sys.exit(main())
