"""Rapprochement en lecture seule du lot AKS réduit. Aucun rapport partiel."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import csv
import hashlib
import json
import re
import sys

ROOT = Path(__file__).resolve().parent
COUNTS = dict(p1=10, p2=8, p3=32, p4=18, p5=20)
FIXED = ("serie", "id_source", "version_kind", "bloc", "placement", "bras")
# Projection ordonnée des six colonnes du registre 21095b899db6ae37db9229276ae1a94402ebdf99.
PLAN = "2e159980476b93b3e25ae5d3acc04d9e067e658602f9dba290b4652e79e51d1d"
P5_INPUTS = {
    "hc-20261230/cumul-p5-20261230.csv": "68ccf4ac87b834b21d8a0ce926f94be08e7fb76e9e4413801b232ac331cee23d",
    "p5-direct/p5.csv": "719d72a59a1a50c84aafbf83856933588cab3df2c951a88bb71e4ca7535ccab4",
    "p5-direct/priorites.csv": "880cbbea41e118128a33e8ede71fe71565a2638fa65490b5f81aa914fdc4af43",
}
V1, V2 = "P3-wave-v1", "P3-renew-v2"
FLOWS = ("target", "witness", "target_health", "witness_health")


class Incomplete(Exception):
    pass


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as src:
        reader = csv.DictReader(src, strict=True)
        fields = reader.fieldnames or []
        check(fields and len(fields) == len(set(fields)), "en-tête CSV")
        rows = list(reader)
        check(all(None not in row and None not in row.values() for row in rows), "ligne CSV tronquée")
        return rows


def index(rows, field):
    result = {r[field]: r for r in rows}
    check(len(rows) == len(result) and all(result), "identifiant absent ou dupliqué")
    return result


def same_ids(actual, expected):
    check(set(actual) <= set(expected), "unité étrangère")
    if set(expected) != set(actual):
        raise Incomplete


def pin(value):
    check(re.fullmatch("[0-9a-f]{64}", value) and value != "0"*64, "empreinte invalide")
    return value


def plan(rows):
    by_id = index(rows, "id_source")
    check(Counter(x["serie"] for x in rows) == COUNTS, "dénominateur du plan")
    check(digest([{k: r[k] for k in FIXED} for r in rows]) == PLAN, "identités ou ordre du plan")
    seen = set()
    for r in rows:
        if r["statut"] == "NOT_RUN":
            check(not r["sha256_resultat"] and not r["strate"], "statut contradictoire")
            continue
        states = ("VERIFIED",) if r["serie"] == "p5" else ("OK", "FAILED", "CENSORED")
        check(r["statut"] in states and r["strate"], "statut non recevable")
        h = pin(r["sha256_resultat"])
        check(h not in seen, "réemploi d'un reçu")
        seen.add(h)
    return by_id


def interval(text):
    if text == "":
        return None
    pair = json.loads(text)
    check(isinstance(pair, list) and len(pair) == 2 and
          all(type(x) is int for x in pair) and pair[0] <= pair[1], "bornes temporelles")
    return pair


def natural(value):
    check(re.fullmatch("0|[1-9][0-9]*", value), "compteur")
    return int(value)


def check_p14(r):
    check(r["strict"] in ("True", "False"), "couverture P1/P4")
    times = [interval(r[k+"_confirm_ns"]) for k in ("api", "cri", "linux")]
    interval(r["decision_ns"])
    rep, missing, gaps = map(natural, (r["replacements"], r["unbound"], r["gaps"]))
    strict = r["strict"] == "True"
    check(missing <= rep and (not strict or (not missing and not gaps and all(times))), "suivi P1/P4")
    check((not rep or r["status"] == "failed") and
          (r["status"] == "failed" or r["status"] == ("ok" if strict else "censored")), "verdict P1/P4")


def check_p2(r, ref):
    check(r["scope"] == "HTTP_ONLY" and r["attribution"] == "INCONCLUSIVE" and
          (r["placement"], r["arm"]) == (ref["placement"], ref["bras"]), "voie P2")
    for f in FLOWS:
        n, ok = natural(r[f+"_n"]), natural(r[f+"_ok"])
        check(n > 0 and ok <= n, "dénominateur de flux")
        if r["status"] == "ok" and (r["arm"] == "control" or f != "target"):
            check(n == ok, "témoin P2")
    check(sum(natural(r["target_"+k]) for k in ("ok", "timeout", "refused")) <=
          natural(r["target_n"]), "issues P2")
    for k in ("last_ok_ns","first_loss_ns","stable_start_ns","stable_confirm_ns","policy_ns","release_ns"):
        interval(r[k])
    if r["after_policy_n"] or r["after_policy_ok"]:
        check(natural(r["after_policy_ok"]) <= natural(r["after_policy_n"]) <= natural(r["target_n"]),
              "fenêtre après règle")
    if r["status"] == "ok":
        if r["arm"] == "control":
            check(r["reason"] == "CONTROL_OK" and not r["policy_ns"] and not r["restored"], "contrôle P2")
        else:
            check(r["reason"] == "REACHABILITY_LOSS" and r["restored"] == "True"
                  and r["stable_start_ns"] and r["stable_confirm_ns"] and r["policy_ns"]
                  and r["release_ns"] and r["after_policy_n"], "quarantaine HTTP")
            proof = json.loads(r["recovery_ns"])
            check(set(proof) == set(FLOWS) and all(interval(json.dumps(v)) for v in proof.values()), "restauration")


def horizons(r):
    def pairs(xs):
        check(len(xs) == len(dict(xs)), "horizon répété")
        return dict(xs)
    x = json.loads(r["by_horizon"], object_pairs_hook=pairs)
    check(set(x) == {"5","10","30","60"} and all(type(n) is int for n in x.values())
          and 0 <= x["5"] <= x["10"] <= x["30"] <= x["60"] <= natural(r["size"]), "horizons P3")
    return x


def check_p3(r):
    n = natural(r["size"])
    check(r["unit"].endswith("-"+r["size"]+"-"+r["workers"]), "taille ou concurrence P3")
    check(r["stable"] in ("True", "False") and natural(r["final_channel_applied"]) <= n and
          natural(r["pre_snapshot_applied_unexpired_at_barrier"]) <= n, "canaux P3")
    counts = horizons(r)
    if r["convergence_ns"]:
        check(natural(r["first_ns"]) <= natural(r["convergence_ns"]), "chronologie P3")
    check((counts["60"] != n or r["convergence_ns"]) and
          r["status"] == ("ok" if counts["60"] == n and r["stable"] == "True" else "censored"), "verdict P3")


def check_lease(r, b):
    fields = ("unit", "size", "workers", "raw_sha256", "result_sha256",
              "pre_snapshot_applied_unexpired_at_barrier")
    check(all(b[k] == r[k] for k in fields), "liaison des baux")
    check(b["size"] == b["valid_at_barrier"] == b["pre_snapshot_applied_unexpired_at_barrier"]
          and natural(b["min_margin_ns"]) > 505_000_000 and natural(b["min_commit_margin_ns"]) > 5_000_000
          and b["preparation_io_limit"] == "6", "bail v2")
    natural(b["pause_ns"])


def check_p5(root, refs):
    tables = []
    for path, sha in P5_INPUTS.items():
        rows = read(root.parent/"runs"/path)
        check(digest(rows) == sha, "table P5 différente de la sélection")
        tables.append(rows)
    early, later, priority = tables
    arms = index(early + later, "id_source")
    same_ids(arms, [u for u in refs if refs[u]["serie"] == "p5"])
    for u,r in arms.items():
        ref = refs[u]
        check(r["rejeu"] == ref["statut"] == "VERIFIED" and r["sha256_resultat"] == ref["sha256_resultat"]
              and r["campagne"].upper() == ref["strate"] and r["bras"] == ref["bras"]
              and r["version_source"] == ref["version_kind"] and r["copies"] == "2"
              and r["fenetre_s"] == "72" and r["evenements"] == "12"
              and natural(r["detections"]) <= 12 and r["budget_get_min"] == u.split("-")[1], "preuve P5")
        if ref["strate"] == "HG":
            items = [x for x in priority if x["id_source"] == u]
            check(len(items) == 3 and {x["priorite"] for x in items} == {"High","Medium","Low"}
                  and all(x["changements"] == "4" and x["bras"] == r["bras"] for x in items)
                  and sum(natural(x["get_source"]) for x in items) == natural(r["get_nominaux"])
                  and sum(natural(x["detections"]) for x in items) == natural(r["detections"]), "classes P5")
    for b in range(1,11):
        pair = [r for u,r in arms.items() if refs[u]["bloc"] == str(b)]
        check(len(pair) == 2 and {r["bras"] for r in pair} == {"Adaptive", "PeriodicUniform"} and
              len({(r["id_source"].rsplit("-",1)[0], r["sha_code"], r.get("sha256_paire")) for r in pair}) == 1,
              "paire P5")
    return arms,priority


def load(root=ROOT):
    refs = plan(read(root/"couverture.csv"))
    if any(r["statut"] == "NOT_RUN" for r in refs.values()):
        raise Incomplete
    tables = {}
    seen = {r["sha256_resultat"] for r in refs.values()}
    for key, series in (("p14",("p1","p4")), ("p2",("p2",)), ("p3",("p3",))):
        rows = index(read(root/(key+".csv")), "unit")
        ids = [u for u,r in refs.items() if r["serie"] in series]
        same_ids(rows, ids)
        for i,u in enumerate(ids):
            r,ref = rows[u],refs[u]
            check(r["status"].upper() == ref["statut"] and r["result_sha256"] == ref["sha256_resultat"],
                  "statut ou reçu divergent")
            h = pin(r["raw_sha256"])
            check(h not in seen, "preuve réutilisée")
            seen.add(h)
            if key == "p14":
                check(ref["strate"] == "P14-v2b", "strate P1/P4")
                check_p14(r)
            elif key == "p2":
                check(ref["strate"] == "P2-http-v1", "strate P2")
                check_p2(r, ref)
            else:
                check(ref["strate"] == (V1 if i < 2 else V2), "strate P3")
                check_p3(r)
        tables[key] = rows
    leases = index(read(root/"p3v2"/"baux.csv"), "unit")
    same_ids(leases, [u for u,r in refs.items() if r["strate"] == V2])
    for u,b in leases.items():
        check_lease(tables["p3"][u],b)
    arms,priority = check_p5(root,refs)
    return refs,tables,leases,arms,priority

def seconds(ns):
    return f"{ns/1e9:.3f}".replace(".",",")


def bounds(group, key):
    vals = [interval(r[key]) for r in group if r[key]]
    if not vals:
        return "—"
    lo,hi = map(median,zip(*vals))
    return f"[{seconds(lo)} / {seconds(hi)}] ({len(vals)}/{len(group)})"


def table(out, header, rows):
    out.append("| " + " | ".join(header) + " |")
    out.append("|" + "---|"*len(header))
    for row in rows:
        check(len(row) == len(header), "colonnes")
        out.append("| " + " | ".join(map(str,row)) + " |")
    out.append("")


def summarize(root=ROOT):
    refs,tables,leases,arms,priority = load(root)
    out = ["# AKS · Bilan du plan réduit", "",
        "**88/88 unités vérifiées dans le [registre public](couverture.csv).** "
        "Les statuts et empreintes des CSV concordent. Les preuves brutes sont privées. "
        "Ce calcul relit les exports issus du rejeu et ne vérifie pas à nouveau les signatures. "
        "Le périmètre ne comprend ni les contrôles complémentaires ni les variantes correctives hors plan.",
        "", "## P1 et P4 · Remplacements et confirmations", "",
        "Les [28 essais](p14.csv) comprennent dix suivis longs et six triplets courts. "
        "Chaque colonne temporelle donne les bornes de la médiane des confirmations observées "
        "depuis la publication signée, en secondes, puis le nombre mesuré sur le total. "
        "Ces bornes décrivent l’incertitude de mesure. Chaque triplet forme un bloc.", ""]
    groups = []
    for label, suffix in (("P1 long grace0", None), ("P4 default","default"),
                           ("P4 grace0","grace0"), ("P4 sigterm","sigterm")):
        data = [r for u,r in tables["p14"].items()
                if (u.endswith("-"+suffix) if suffix else u.startswith("p1-"))]
        counts = Counter(r["status"] for r in data)
        groups.append([label,len(data),counts["ok"],counts["failed"],counts["censored"],
                       sum(natural(r["replacements"]) > 0 for r in data),
                       sum(r["strict"] == "True" for r in data),
                       *(bounds(data,k+"_confirm_ns") for k in ("api","cri","linux"))])
    table(out,["Profil","Essais","Favorables","Défavorables","Censurés","Avec remplacement",
               "Suivi strict","API (s)","CRI (s)","Linux (s)"],groups)
    out += ["Un suivi strict peut relever un remplacement. Le verdict défavorable couvre aussi "
            "les retours ou une action inattendue. La présence Linux ne suffit pas à prouver le maintien "
            "d’un service utile.", "", "## P2 · Connexions HTTP neuves", "",
            "Les [huit essais](p2.csv) couvrent deux blocs. Les trois contrôles simultanés sont le témoin "
            "et la santé locale des deux serveurs. La confirmation correspond au cinquième échec de la "
            "séquence depuis le signal. Les fractions de requêtes servent à décrire le trafic.", ""]
    groups=[]
    for arm in ("quarantine","control"):
        for placement in ("intra","inter"):
            rows=[r for r in tables["p2"].values() if (r["arm"],r["placement"]) == (arm,placement)]
            q=arm=="quarantine"
            def rate(prefix):
                if not all(r[prefix+"_n"] for r in rows):
                    return "—"
                return str(sum(natural(r[prefix+"_ok"]) for r in rows))+"/"+str(sum(natural(r[prefix+"_n"]) for r in rows))
            counts=Counter(r["status"] for r in rows)
            restored=[r for r in rows if r["restored"]]
            groups.append(["Quarantaine" if q else "Témoin",placement,len(rows),counts["ok"],counts["failed"],
                counts["censored"],rate("target"),rate("after_policy") if q else "—",
                sum(all(r[k+"_ok"]==r[k+"_n"] for k in FLOWS[1:]) for r in rows),
                bounds(rows,"stable_confirm_ns") if q else "—",
                f"{sum(r['restored']=='True' for r in restored)}/{len(restored)}" if restored else "—"])
    table(out,["Bras","Placement","Essais","Favorables","Défavorables","Censurés","Succès cible",
               "Succès après règle","Essais avec 3 contrôles intacts","Confirmation (s)","Restaurés / mesurés"],groups)
    out += ["**Attribution réseau indéterminée pour les six quarantaines.** "
            "La perte de joignabilité HTTP et la restauration se mesurent indépendamment. "
            "Le relevé de politique et les sondes ne prouvent pas quelle règle a rejeté un paquet. "
            "Une attribution de refus ne s’applique pas aux deux témoins.", "",
            "## P3 · Convergence des vagues et validité des baux", "",
            "Les [32 vagues](p3.csv) sont regroupées par taille, concurrence et version. "
            "Le nombre de réconciliations concurrentes ne change pas le nombre de nœuds. "
            "Les cibles partagent une vague et une file. Les horizons comptent les confirmations "
            "par cible depuis sa signature. La médiane de convergence part de la première signature "
            "de la vague et porte sur les vagues pour lesquelles toutes les confirmations existent.", ""]
    cells=defaultdict(list)
    for u,r in tables["p3"].items():
        cells[natural(r["size"]),natural(r["workers"]),refs[u]["strate"]].append(r)
    groups=[]
    for (n,c,v),rows in sorted(cells.items()):
        total=n*len(rows)
        done=[natural(r["convergence_ns"]) for r in rows if r["convergence_ns"]]
        conv=f"{seconds(median(done))} ({len(done)}/{len(rows)})" if done else "—"
        ratios=[f"{sum(horizons(r)[h] for r in rows)}/{total}" for h in ("5","10","30","60")]
        valid=sum(natural(leases[r["unit"]]["valid_at_barrier"]) for r in rows) if v==V2 else None
        groups.append([n,c,"v2" if v==V2 else "v1",len(rows),sum(r["status"]=="censored" for r in rows),
            *ratios,conv,f"{valid}/{total}" if valid is not None else "—",
            f"{sum(natural(r['final_channel_applied']) for r in rows)}/{total}"])
    table(out,["Taille","Concurrence","Strate","Vagues","Censurées","5 s","10 s","30 s","60 s",
               "Convergence (s)","Baux au départ","Canaux appliqués à la fin"],groups)
    out += ["Les deux premières vagues v1 ont des lectures initiales successives. "
            "La validité simultanée de leurs baux reste indéterminée. "
            f"Les [baux v2](p3v2/baux.csv) ont été rapprochés pour {len(leases)}/30 vagues. "
            f"La marge minimale à la barrière est de {seconds(min(natural(b['min_margin_ns']) for b in leases.values()))} s. "
            f"La pause médiane de préparation vaut {seconds(median(natural(b['pause_ns']) for b in leases.values()))} s. "
            "La préparation peut modifier le retard en file. La confirmation API et le dernier état "
            "du canal sont deux observations distinctes. Une ou deux vagues par cellule ne permettent "
            "pas d’isoler un effet causal de la concurrence.", "", "## P5 · Détection, coût et fraîcheur", "",
            "Les [quatre paires initiales](../runs/hc-20261230/cumul-p5-20261230.csv) et les "
            "[six paires HG](../runs/p5-direct/p5.csv) restent séparées. Chaque bras dure 72 secondes. "
            "Les GET ci-dessous sont les lectures nominales de la source. Les requêtes à Kubernetes en sont exclues.", ""]
    pairs=defaultdict(list)
    for u,r in arms.items():
        pairs[refs[u]["strate"],r["budget_get_min"]].append(r)
    groups=[]
    for (v,b),rows in sorted(pairs.items()):
        def gets(arm):
            return sum(natural(r["get_nominaux"]) for r in rows if r["bras"]==arm)
        groups.append([v,b,len(rows)//2,f"{sum(natural(r['detections']) for r in rows)}/{12*len(rows)}",
            gets("Adaptive"),gets("PeriodicUniform")])
    table(out,["Version","GET/min","Paires","Détections","GET Adaptive","GET PeriodicUniform"],groups)
    low=[r for r in priority if r["priorite"]=="Low" and r["bras"]=="Adaptive"]
    out += [f"Sur les six bras HG Adaptive, {sum(natural(r['depassements'])>0 for r in low)}/6 présentent "
            "au moins un dépassement de τ en [priorité basse](../runs/p5-direct/priorites.csv). "
            "Les réglages de fraîcheur diffèrent selon la stratégie. Les détections ne démontrent "
            "ni respect systématique de τ, ni absence de famine, ni supériorité à coût égal.", "",
            "## Portée", "", "Les tirets indiquent une mesure indisponible ou sans objet. "
            "Aucune cellule manquante n’est imputée à zéro. Les protocoles ont des objectifs distincts. "
            "Aucun taux de réussite commun n’est calculé. Voir les [contrats de lecture](LECTURE.md) "
            "et les [conditions propres à P3](p3v2/LECTURE.md).", ""]
    return "\n".join(out)


def main():
    try:
        report=summarize()
    except (Incomplete,FileNotFoundError):
        print("Lot incomplet. Aucun bilan émis.", file=sys.stderr)
        return 2
    except (OSError,csv.Error,ValueError,TypeError,KeyError,IndexError):
        print("Incohérence des preuves publiques. Aucun bilan émis.",file=sys.stderr)
        return 3
    sys.stdout.buffer.write(report.encode("utf-8"))
    return 0


if __name__=="__main__":
    sys.exit(main())
