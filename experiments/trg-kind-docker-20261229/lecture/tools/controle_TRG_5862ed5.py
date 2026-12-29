#!/usr/bin/env python3
"""Filtre hors ligne pour la sortie JSON de tools/complete.py de TRG 2.0-kind.

Exemple depuis la racine de la reprise privée, avec un rapport fraîchement généré
    python3 controle_TRG_5862ed5.py kindnet --report /chemin/controle.json

Lecture seule. Aucun accès à Docker, à Kubernetes ou au réseau. Ce filtre vérifie
la cohérence du rapport pour chaque voie. Il ne garantit ni la fraîcheur ni
l'authenticité du rapport. En exploitation, le produire avec tools/complete.py
sous verrou et le confronter au rejeu. Ne jamais utiliser un rapport simulé.
Codes de sortie 0 = couverture de la voie, 2 = partielle, 3 = fichier incohérent.
Ce programme ne ferme aucun cluster. Le statut scientifique reste distinct.
"""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
import sys

SHA = "aba7dc968b98679e563223a7772ef5d699203fa3bad8c08a7b85fada03a3821d"
P2_PILOTS = "p2-attributed-pilots"
KIN_QUAL = {
    "p5-periodicuniform", "p5-adaptive", "p4-grace0", "p4-sigterm", "p4-default",
    "p1-long", "p3-wave", "p3-ramp-20", "p3-ramp-40", "p3-ramp-80",
    "p5-cal-120-periodicuniform", "p5-cal-120-adaptive",
    "p5-cal-180-adaptive", "p5-cal-180-periodicuniform",
}
CAP = dict(p1=10, p2=40, p3=160, p4=90, p5=120)


def require(value, msg):
    if not value:
        raise ValueError(msg)


def unique_pairs(items):
    result = {}
    for k, v in items:
        require(k not in result, "Clé JSON dupliquée " + k)
        result[k] = v
    return result


def load_protocol(path):
    data = Path(path).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "Protocole différent de TRG 2.0-kind")
    return json.loads(data, object_pairs_hook=unique_pairs)


def ids(report, name):
    v = report[name]
    require(isinstance(v, list) and all(isinstance(s, str) and s.strip() for s in v), name)
    require(len(set(v)) == len(v), "Doublon dans " + name)
    return set(v)


def evaluate(proto, r, lane):
    require(lane in ("kindnet", "p2", "all"), "Voie inconnue")
    kin = {t["id"]: t["exp"] for t in proto["main"]}
    p2 = {t["id"]: t["exp"] for t in proto["p2"]}
    extras = {t["id"] for t in proto["supplementary"]}
    require((len(kin), len(p2), len(extras)) == (196, 40, 39), "Plan inattendu")
    main = {**kin, **p2}
    require(len(main) == 236 and not extras.intersection(main), "Chevauchement des plans")
    missing, controls = ids(r, "missing"), ids(r, "controls_missing")
    qual, pending = ids(r, "qualifications_missing"), ids(r, "pending")
    gaps = ids(r, "pairs_incomplete")
    require(missing <= set(main) and controls <= extras, "Identifiant inconnu ou historique")
    require(qual <= KIN_QUAL | {P2_PILOTS}, "Qualification inconnue")
    by_exp = Counter(main[k] for k in missing)
    expected = {k: total - by_exp[k] for k, total in CAP.items()}
    require(r["by_experiment"] == expected, "Sous-totaux par expérience incohérents")
    expected_nums = dict(denominator=420, covered=420-len(missing), missing_count=len(missing),
                         controls_expected=39, controls_executed=39-len(controls))
    for k, v in expected_nums.items():
        require(type(r[k]) is int and r[k] == v, "Total incohérent " + k)
    require(r["complete"] is (not any((missing, controls, qual, pending, gaps))),
            "Indicateur global incohérent")
    expected_gaps = set()
    for seq, absent in [(proto["main"], missing), (proto["supplementary"], controls)]:
        pairs = {}
        for trial in seq:
            if trial["exp"] == "p5":
                pairs.setdefault(trial["pair"]["pair_id"], []).append(trial["id"])
        for name, pair in pairs.items():
            require(len(pair) == 2, "Paire du plan invalide")
            a, b = [key in absent for key in pair]
            require(not (a and not b), "Ordre de paire impossible")
            if a != b:
                expected_gaps.add(name)
    require(gaps == expected_gaps, "Liste des paires incomplètes incohérente")
    need_kin, need_p2 = lane != "p2", lane != "kindnet"
    q = qual & ((KIN_QUAL if need_kin else set()) | ({P2_PILOTS} if need_p2 else set()))
    wanted = (set(kin) if need_kin else set()) | (set(p2) if need_p2 else set())
    missing_here = missing & wanted
    blocked = bool(missing_here or (need_kin and (controls or gaps)) or q or pending)
    return {
        "voie": lane, "couverture_voie_suffisante": not blocked,
        "couverture_globale_complete": r["complete"],
        "cumul": r["covered"], "plan_initial": 420,
        "kindnet_ajoutes": 196 - len(missing & set(kin)), "kindnet_attendus": 196,
        "p2_ajoutes": 40 - len(missing & set(p2)), "p2_attendus": 40,
        "controles_realises": 39-len(controls), "controles_attendus": 39,
        "unites_principales_manquantes_voie": len(missing_here),
        "qualifications_manquantes_voie": sorted(q),
        "tentatives_ouvertes_toutes_voies": len(pending),
        "paires_incompletes_kindnet": sorted(gaps),
        "portee": "Couverture déclarée dans le rapport. Rejeu et sauvegarde restent nécessaires.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=("kindnet", "p2", "all"))
    parser.add_argument("--protocol", type=Path, default=Path("protocol.yaml"))
    parser.add_argument("--report", type=Path, required=True)
    opt = parser.parse_args()
    try:
        proto = load_protocol(opt.protocol)
        report = json.loads(opt.report.read_bytes(), object_pairs_hook=unique_pairs)
        result = evaluate(proto, report, opt.lane)
    except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
        print("Contrôle impossible — " + str(exc), file=sys.stderr)
        return 3
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["couverture_voie_suffisante"] else 2


if __name__ == "__main__":
    sys.exit(main())
