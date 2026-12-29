#!/usr/bin/env python3
"""Sensibilité RQ4. Les colonnes publiées ne contiennent que des écarts de temps et des pseudonymes."""
from collections import Counter, defaultdict
from pathlib import Path
from functools import lru_cache
import argparse
import csv
import json
import math
import random
import re
import statistics as stat

NS = 10**9
H, N, D, BOTH = "historical", "continuation", "supplementary", "cumulative"
U, A = "PeriodicUniform", "Adaptive"
SLOTS = {f"{c.lower()}-{i}": c for c in ("High", "Medium", "Low") for i in range(1, 5)}
API, UTC, MONO = "api", "put_utc", "put_mono"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def alone(rows):
    items = list(rows)
    require(len(items) == 1, "Correspondance absente ou ambiguë")
    return items[0]


def rows(path):
    require(not path.is_symlink(), "Lien symbolique refusé")
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def entries(path):
    require(not path.is_symlink(), "Lien symbolique refusé")
    with path.open(encoding="utf-8") as stream:
        yield from (json.loads(line) for line in stream)


def ns(seconds):
    return round(float(seconds)*NS)


def separated(x, y):
    return y[0] > x[1] or x[0] > y[1]


def record(pair, s, slot, api, wall, mono, offset, slack, origin, drift):
    """PUT UTC bas − API haut = Δ(UTC−monotone) − marge − délai avant émission."""
    require(wall[0] - api[1] == offset - slack - origin, "Identité des horloges")
    item = dict(stratum=pair["stratum"], pair=pair["pair"], budget_cpm=int(pair["budget_cpm"]),
                strategy=s, criticality=SLOTS[slot], slot=slot)
    for name, bounds in ((API, api), (UTC, wall), (MONO, mono)):
        if bounds:
            require(0 <= bounds[0] <= bounds[1] < 30*NS, "Vérifier ordre, origine ou plafond de latence")
        item[name+"_low_ns"] = bounds[0] if bounds else None
        item[name+"_high_ns"] = bounds[1] if bounds else None
    item.update(utc_disjoint=separated(api, wall),
                mono_disjoint=separated(api, mono) if mono else None,
                utc_minus_api_upper_ns=wall[0]-api[1],
                offset_at="api_end" if mono is None else "put_start", offset_change_ns=offset,
                slack_clock="utc" if mono is None else "monotonic",
                api_end_minus_put_start_ns=slack, issued_minus_post_start_ns=origin,
                wall_span_minus_elapsed_ns=drift)
    return item


def historical(root, design):
    out, apart = [], set()
    for x in rows(root / "p5-audit.csv"):
        key = x["pair_id"], x["strategy"], x["slot"]
        pair = design[H, key[0]]
        val = lambda name: int(x[name])
        lo, hi = val("post_start_mono_ns"), val("post_end_mono_ns")
        api = max(0, val("api_last_start_mono_ns")-hi), val("api_first_end_mono_ns")-lo
        issued = val("issued_utc_ns")
        wall = val("put_start_utc_ns")-issued, val("put_headers_utc_ns")-issued
        require(tuple(map(ns, json.loads(x["api_s"]))) == api and
                tuple(map(ns, json.loads(x["put_utc_s"]))) == wall, "Bornes historiques")
        post_offset = val("post_utc_minus_mono_ns")
        end_offset = val("api_utc_minus_mono_ns")
        delta = end_offset-post_offset
        slack = val("api_first_end_mono_ns")+end_offset-val("put_start_utc_ns")
        origin = issued - (lo+post_offset)
        require(delta == val("offset_change_ns") and slack == val("api_utc_slack_ns")
                and origin == val("issued_after_post_start_ns"), "Décalages historiques")
        item = record(pair, key[1], key[2], api, wall, None, delta, slack, origin,
                      wall[1]-wall[0]-val("put_elapsed_mono_ns"))
        require(x["disjoint"] == str(item["utc_disjoint"]), "Disjonction historique")
        if item["utc_disjoint"]:
            apart.add(key)
            require(not separated(json.loads(x["api_utc_s"]), json.loads(x["put_utc_s"]))
                    and not separated(json.loads(x["projected_s"]), json.loads(x["api_s"])),
                    "Sensibilité des origines historiques")
        out.append(item)
    listed = {(x["pair_id"], x["strategy"], x["slot"]) for x in rows(root / "p5-disjoint.csv")}
    require(apart == listed and len(apart) == 7, "Liste historique discordante")
    return out


def linkage(logs, filename, result):
    def trace(name):
        return entries(logs / (filename+"-"+name+".jsonl"))
    status = defaultdict(list)
    calls = defaultdict(list)
    for phase in trace("status"):
        status[phase["reconcile_id"]].append(phase)
    for op in trace("transport"):
        if op["method"] == "PUT":
            calls[op["reconcile_id"]].append(op)
    links = alone(trace("joined"))["links"]
    for e in result["events"]:
        slot = e["slot"]
        name = "p5-"+slot
        link = alone(x for x in links if x["name"] == name and x["decision"]
                     and x["decision"]["state"] == "REVOKED")
        rid = link["reconcile_id"]
        tr = link["transport"]
        require(rid and link["evidence"] == "attributed" and link["http_code"] == 200 and
                link["retry_after_conflict"] is None and tr == alone(calls[rid]) and not tr["failed"]
                and tr["code"] == 200 and tr["path"].endswith("/"+name+"/status")
                and tr["reconcile_id"] == rid, "PUT non attribué")
        for phase in ("decision", "request", "response"):
            a = link[phase]
            require(a in status[rid] and a["uid"] == link["uid"] and a["phase"] == phase
                    and a["state"] == "REVOKED" and not a["failed"] and a["name"] == name,
                    "Phase de réconciliation discordante")
        start, end = tr["start_clock_mono_ns"], tr["headers_clock_mono_ns"]
        require(link["write_bounds"] == [start, end] and
                link["decision"]["mono_ns"] <= link["request"]["mono_ns"] <= start <= end
                <= link["response"]["mono_ns"], "Chronologie PUT")
        yield e, tr


def posts(path):
    """Lire uniquement les POST, retenir les bornes, le sujet et l'heure signée."""
    from datetime import datetime, timezone
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    found = {}
    require(not path.is_symlink(), "Lien symbolique refusé")
    with path.open(encoding="utf-8") as file:
        for line in file:
            if '"POST"' not in line:
                continue
            row = json.loads(line)
            if row["method"] != "POST":
                continue
            stmt = row["record"]["statement"]
            ref = row["subject"]
            require(row["status"] == "OK" and row["route"] == "revoke" and ref not in found
                    and stmt["subject"] == ref and stmt["status"].upper() == "REVOKED"
                    and stmt["version"] == 2, "Publication non identifiable")
            stamp = stmt["issued_at"].replace("Z", "+00:00")
            require(re.fullmatch(r".*T\d\d:\d\d:\d\d(?:\.\d{1,6})?\+00:00", stamp), "Précision UTC")
            elapsed = datetime.fromisoformat(stamp)-epoch
            issued = (elapsed.days*86400+elapsed.seconds)*NS+elapsed.microseconds*1000
            found[ref] = row["start"], row["end"], issued
    require(len(found) == 12, "Douze POST requis")
    return found


def continuation(source, public, design):
    expected = {(x["pair"], x["strategy"], x["slot"]): x for x in rows(public/"p5-events.csv")
                if x["stage"] in ("main", "supplementary")}
    require(len(expected) == 816, "Périmètre de continuation")
    out = []
    logs = source/"logs"
    for path in sorted(logs.glob("*p5*-result.jsonl")):
        result = alone(entries(path))
        if result["pilot"] or result["calibration"]:
            continue
        name = path.name.removesuffix("-result.jsonl")
        require(result["complete"] is True and result["source_complete"] is True
                and result["duration_s"] == 72 and result["attempt_id"] == name, "Résultat non clos")
        pair = design[D if result["supplementary"] else N, result["pair_id"]]
        s = result["strategy"]
        base = result["accounting"]["initial"]["end_mono_ns"]
        issued_base = set()
        signed = posts(source/"raw"/name/"source"/"access.jsonl")
        for e, tr in linkage(logs, name, result):
            slot = e["slot"]
            published = expected.pop((pair["pair"], s, slot))
            p, q, issued = signed.pop(e["artifact_ref"])
            x, y = p["mono_ns"], q["mono_ns"]
            issued_base.add(issued-ns(e["t0_s"]))
            require(e["signed_verified"] and e["read_revoked"] and e["observed_through_end"]
                    and p["utc_ns"]-1000 <= issued <= q["utc_ns"] and x <= y
                    and [x, y] == [base+ns(v) for v in e["t0_bounds_s"]]
                    and [x, y] == [base+ns(published[k]) for k in ("t0_low_s", "t0_high_s")],
                    "Origine de révocation non vérifiée")
            l, h = [base+ns(v) for v in e["state_bounds_s"]]
            api = max(0, l-y), h-x
            require(api == (ns(published["low_s"]), ns(published["high_s"]))
                    and published["pair_status"] == "paired" and published["censored"] == "False",
                    "Bornes API non reproduites")
            start = tr["start_clock_mono_ns"]
            mono = max(0, start-y), tr["headers_clock_mono_ns"]-x
            wall = tr["start_ns"]-issued, tr["headers_ns"]-issued
            step = (tr["start_ns"]-start)-(p["utc_ns"]-x)
            out.append(record(pair, s, slot, api, wall, mono, step, h-start, issued-p["utc_ns"],
                              wall[1]-wall[0]-tr["elapsed_mono_ns"]))
        require(not signed and len(issued_base) == 1, "Origine des douze publications")
    require(not expected, "Événements non corroborés")
    return out


def extract(old, new, synthesis, source):
    design = {(r["stratum"], r["design"]): r for r in rows(synthesis/"rq4-pairs.csv")
              if r["status"] == "paired"}
    require(len(design) == 62, "Plan de 60 paires et deux témoins")
    return historical(old, design) + continuation(source, new, design)


def validate(obs):
    """Les statistiques publiques se recalculent sans consulter les identifiants des requêtes."""
    output = []
    for z in obs:
        cohort, alias, s, slot = z["stratum"], z["pair"], z["strategy"], z["slot"]
        b = int(z["budget_cpm"])
        require(cohort in (H, N, D) and b in (120, 180) and s in (U, A) and slot in SLOTS,
                "Catégorie invalide")
        require(re.fullmatch(r"[HP][0-9]{3}", alias) and
                ((cohort == H and alias[0] == "H" and 1 <= int(alias[1:]) <= 28)
                 or (cohort == N and alias[0] == "P" and 1 <= int(alias[1:]) <= 32)
                 or (cohort == D and alias in ("P033", "P034"))),
                "Pseudonyme non conforme")
        def bounds(label):
            return int(z[label+"_low_ns"]), int(z[label+"_high_ns"])
        row = record(z, s, slot, bounds(API), bounds(UTC), bounds(MONO) if cohort != H else None,
                     *(int(z[k]) for k in ("offset_change_ns", "api_end_minus_put_start_ns",
                                          "issued_minus_post_start_ns", "wall_span_minus_elapsed_ns")))
        require(set(z) == set(row) and all(("" if row[k] is None else str(row[k])) ==
                ("" if z[k] is None else str(z[k])) for k in row), "Table dérivée incohérente")
        output.append(row)
    expected = {(H, 120): 15, (H, 180): 13, (N, 120): 15, (N, 180): 17, (D, 120): 1, (D, 180): 1}
    counts = Counter((x["stratum"], x["budget_cpm"], x["pair"]) for x in output)
    unique = {(x["pair"], x["slot"], x["strategy"]) for x in output}
    require(Counter((a, b) for a, b, _ in counts) == expected
            and set(counts.values()) == {24} and len(unique) == len(output) == 1488,
            "Taille de la population")
    return sorted(output, key=lambda x: (x["pair"], x["slot"], x["strategy"]))


def latency(x, label):
    return x[label+"_low_ns"]/NS, x[label+"_high_ns"]/NS


def score(bounds):
    return A if bounds[1] < 0 else U if bounds[0] > 0 else "indeterminate"


def diff(cell, label):
    a, u = (latency(cell[s], label) for s in (A, U))
    return a[0]-u[1], a[1]-u[0]


def average(block):
    return tuple(stat.mean(q) for q in zip(*block))


@lru_cache(maxsize=12)
def samples(n, b):
    rng = random.Random(f"trg.p5.bootstrap.v1:20261227:{b}")
    return [rng.choices(range(n),k=n) for _ in range(5000)]


def bootstrap(blocks, b):
    # Même schéma que le contraste principal. Les tirages sont des paires entières.
    n = len(blocks)
    if n < 10:
        return None, None
    low, high = zip(*blocks)
    def endpoint(values, j):
        draws = (sum(map(values.__getitem__, indices))/n for indices in samples(n,b))
        return sorted(draws)[j]
    return endpoint(low,125), endpoint(high,4874)


def summarize(obs):
    table = []
    for group in (H, N, BOTH, D):
        stages = (H, N) if group == BOTH else (group,)
        for b in (120, 180):
            for c in ("High", "Medium", "Low"):
                cells = defaultdict(dict)
                for x in obs:
                    if x["budget_cpm"] == b and x["stratum"] in stages and x["criticality"] == c:
                        cells[x["pair"], x["slot"]][x["strategy"]] = x
                # Aucun PUT horodaté sur le monotone commun n'existe dans la strate historique.
                labels = (API, UTC, MONO) if group in (N, D) else (API, UTC)
                excluded = {k for k, v in cells.items() if any(q["utc_disjoint"] for q in v.values())}
                for label in labels:
                    for cut in ((False, True) if group in (H, BOTH) else (False,)):
                        contrasts = defaultdict(list)
                        original = defaultdict(list)
                        arms = defaultdict(list)
                        changed = reversed_rank = 0
                        for key, cell in cells.items():
                            if cut and key in excluded:
                                continue
                            pair = key[0]
                            d, d0 = diff(cell, label), diff(cell, API)
                            original[pair].append(d0)
                            contrasts[pair].append(d)
                            changed += score(d) != score(d0)
                            reversed_rank += {score(d), score(d0)} == {U, A}
                            for s in (U, A):
                                arms[s].append(latency(cell[s], label))
                        require(set(contrasts) == {pair for pair, slot in cells}, "Paire vide en sensibilité")
                        blocks = [average(q) for q in contrasts.values()]
                        baseline = [average(q) for q in original.values()]
                        effects = average(blocks)
                        low, high = bootstrap(blocks, b)
                        r = dict(stratum=group, budget_cpm=b, criticality=c, metric=label,
                                 scope="without_utc_disjoint" if cut else "all",
                                 pairs=len(blocks), matched_slots=len(arms[U]),
                                 excluded_slots=len(cells)-len(arms[U]),
                                 latency_s_low=effects[0], latency_s_high=effects[1],
                                 ci95_low_s=low, ci95_high_s=high, faster=score(effects),
                                 slot_ranks_changed=changed, slot_reversals=reversed_rank,
                                 pair_ranks_changed=sum(score(d) != score(d0) for d,d0 in zip(blocks, baseline)),
                                 pair_reversals=sum({score(d), score(d0)} == {U,A} for d,d0 in zip(blocks, baseline)))
                        for level, items in (("slot", [v for q in contrasts.values() for v in q]), ("pair", blocks)):
                            ranks = Counter(map(score, items))
                            for a in (U, A, "indeterminate"):
                                r[level+"_"+a] = ranks[a]
                        for s in (U, A):
                            r[s+"_median_low_s"], r[s+"_median_high_s"] = map(stat.median, zip(*arms[s]))
                            r[s+"_yes_5s"] = sum(h <= 5 for l, h in arms[s])
                            r[s+"_unknown_5s"] = sum(l <= 5 < h for l, h in arms[s])
                        table.append(r)
    return table


def crosscheck(history, synthesis, table):
    """Contrôler les 6 effets principaux et chaque strate, y compris les analyses de retrait."""
    def near(x, y):
        return (y is None and x == "") or (y is not None and math.isclose(float(x), y, abs_tol=1e-10))
    reference = rows(synthesis/"rq4-effects.csv")
    old = rows(history/"p5-sensitivity.csv")
    for x in table:
        b, c, cohort, label = x["budget_cpm"], x["criticality"], x["stratum"], x["metric"]
        full = x["scope"] == "all"
        if label == API:
            r = alone(v for v in reference if v["stratum"] == cohort and int(v["budget_cpm"]) == b
                      and v["criticality"] == c and (v["scope"] == "all") == full)
            require(all(near(r["latency_s_"+k], x["latency_s_"+k])
                    and near(r["latency_s_ci95_"+k], x["ci95_"+k+"_s"]) for k in ("low","high")),
                    "Contrastes principaux non reproduits")
        if cohort == H:
            r = alone(v for v in old if v["metric"] == label+"_s" and int(v["budget_cpm"]) == b
                      and v["criticality"] == c and (v["scope"] == "all") == full)
            require(all(near(json.loads(r["paired_difference_s"])[j], x["latency_s_"+k])
                    and near(json.loads(r["ci95_s"])[j], x["ci95_"+k+"_s"])
                    for j,k in enumerate(("low","high"))) and
                    int(r["slots_changing_classification"]) == x["slot_ranks_changed"]
                    and int(r["slots_reversed"]) == x["slot_reversals"], "Sensibilité historique non reproduite")


def french(x):
    return f"{x:.3f}".replace(".", ",")


def bracket(row, prefix="latency_s_", suffix=""):
    l, h = (row[prefix+k+suffix] for k in ("low","high"))
    return f"[{french(l)} à {french(h)}]"


def report(obs, table):
    """Texte pour la population finale uniquement. Les témoins restent hors agrégation."""
    def subset(group, metric, scope="all"):
        return [v for v in table if v["stratum"] == group and v["scope"] == scope and v["metric"] == metric]
    def total(group, metric, column):
        return sum(x[column] for x in subset(group, metric))
    def ranks(group, metric):
        return " / ".join(str(total(group, metric, "slot_"+k)) for k in (U, A, "indeterminate"))
    def span(items, column):
        values = [v[column]/1e6 for v in items]
        return french(min(values))+" à "+french(max(values))
    def n_unknown(metric):
        return sum(total(BOTH, metric, s+"_unknown_5s") for s in (U,A))
    historic = [v for v in obs if v["stratum"] == H and v["utc_disjoint"]]
    new = [v for v in obs if v["stratum"] == N]
    controls = [v for v in obs if v["stratum"] == D]
    require(len(historic) == 7 and all(v["utc_minus_api_upper_ns"] > 0 for v in historic),
            "Statut des sept cas historiques")
    require(not any(v["utc_disjoint"] or v["mono_disjoint"] for v in new+controls),
            "Comparer les nouveaux cas séparément")
    require(all(v["slot_reversals"] == 0 and v["pair_reversals"] == 0 for v in table),
            "Inversion certaine à expliquer")
    def delta(metric):
        return max(abs(a["latency_s_"+side]-b["latency_s_"+side]) for side in ("low","high")
                   for a,b in zip(subset(BOTH,metric), subset(BOTH,metric,"without_utc_disjoint")))
    lines = [
        "### RQ4 — Sensibilité à la mesure du PUT",
        "",
        "**La mesure principale reste le délai de détection API.** Elle encadre le POST et la première "
        "observation de l'état révoqué sur l'horloge monotone. Le diagnostic PUT UTC part de l'instant "
        "d'émission signé, antérieur à la signature, et borne l'écriture entre le début du PUT de statut "
        "et la réception des en-têtes HTTP 200. Ces deux définitions diffèrent par leur origine et leur "
        "événement final. La reprise permet aussi de mesurer le PUT sur la même horloge monotone que "
        "le POST, en conservant ses deux bornes.",
        "",
        "**Sept intervalles historiques restent disjoints sur 672.** Leur borne basse PUT UTC dépasse la "
        f"borne haute API de {span(historic, 'utc_minus_api_upper_ns')} ms. La variation de l'écart "
        f"UTC − monotone entre début du POST et fin du relevé API vaut +{span(historic, 'offset_change_ns')} ms. "
        "On retrouve exactement le dépassement en retranchant de cette variation la marge UTC entre début "
        "du PUT et fin du relevé API, puis le délai UTC entre début du POST et émission. Cette identité "
        "ne détermine pas la cause du décalage. Les sept cas se recoupent avec l'API réexprimée en UTC "
        "depuis l'émission et, séparément, avec la projection monotone locale du PUT. Aucune borne "
        "principale n'est remplacée.",
        "",
        "Dans la reprise, les 768 événements principaux et les 48 événements témoins ont chacun une "
        "décision REVOKED attribuée à un PUT 200 unique sans conflit. Aucune disjonction avec l'API, "
        "en UTC comme en monotone. La variation d'écart UTC − monotone mesurée cette fois entre début "
        f"du POST et début du PUT vaut {span(new,'offset_change_ns')} ms sur les 768 événements. "
        "Les témoins restent hors cumul.",
        "",
        "Le tableau donne les bornes de la différence moyenne Adaptive − PeriodicUniform et son enveloppe "
        "bootstrap à 95 %, en secondes. Les 5 000 tirages portent sur les 30 paires entières de chaque "
        "budget. Une borne négative indique un délai plus court pour Adaptive à cette extrémité de l'intervalle.",
        "",
        "| Budget | Classe | Δ API | IC API | Δ PUT UTC | IC PUT UTC |",
        "|---:|---|---:|---:|---:|---:|",
    ]
    for api, utc in zip(subset(BOTH,API), subset(BOTH,UTC)):
        lines.append(f"| {api['budget_cpm']} | {api['criticality']} | {bracket(api)} | "
                     f"{bracket(api, 'ci95_', '_s')} | {bracket(utc)} | {bracket(utc, 'ci95_', '_s')} |")
    lines += [
        "",
        f"Sur les 720 comparaisons de cibles appariées, les effectifs Uniform plus rapide / Adaptive plus "
        f"rapide / indéterminé passent de {ranks(BOTH,API)} en API à {ranks(BOTH,UTC)} en PUT UTC. "
        f"Le classement change pour {total(BOTH,UTC,'slot_ranks_changed')}/720 cibles "
        f"({total(H,UTC,'slot_ranks_changed')}/336 historiques et "
        f"{total(N,UTC,'slot_ranks_changed')}/384 nouvelles) et "
        f"{total(BOTH,UTC,'pair_ranks_changed')}/180 contrastes par paire et classe. "
        f"Le PUT monotone change {total(N,MONO,'slot_ranks_changed')}/384 classements dans la reprise. "
        "Aucune préférence certaine ne s'inverse. À 5 s, le nombre d'événements indéterminés "
        f"passe de {n_unknown(API)} à {n_unknown(UTC)} sur 1 440 en PUT UTC.",
        "",
        "Les deux enveloppes de chaque budget favorisent Adaptive en High et Uniform en Low. Elles "
        "incluent zéro en Medium. Retirer symétriquement les sept cibles historiques et leurs homologues "
        f"déplace les bornes de Δ d'environ {french(delta(API))} s au maximum en API et "
        f"{french(delta(UTC))} s en PUT UTC. Ces analyses laissent inchangés le coût nominal et son verdict.",
        "",
    ]
    return "\n".join(lines)


def save(destination, obs, table):
    require(not destination.exists() and not destination.is_symlink(), "Destination neuve requise")
    text = report(obs, table)
    destination.mkdir(mode=0o700)
    for name, items in (("events", obs), ("disjoint", [v for v in obs if v["utc_disjoint"]]),
                        ("effects", table)):
        with (destination/f"rq4-put-{name}.csv").open("x", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(items[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(items)
    with (destination/"RQ4-put.md").open("x", encoding="utf-8") as stream:
        stream.write(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    full = modes.add_parser("extract", help="Vérifier et calculer depuis les journaux locaux")
    for field in ("HIST","NEW","SYNTH","CONTINUATION","DEST"):
        full.add_argument(field, type=Path)
    public = modes.add_parser("replay", help="Recalculer sur la table publique")
    for field in ("EVENTS","DEST"):
        public.add_argument(field, type=Path)
    args = parser.parse_args()
    private = args.action == "extract"
    obs = validate(extract(args.HIST, args.NEW, args.SYNTH, args.CONTINUATION)
                   if private else rows(args.EVENTS))
    effects = summarize(obs)
    if private:
        crosscheck(args.HIST, args.SYNTH, effects)
    save(args.DEST, obs, effects)


if __name__ == "__main__":
    main()
