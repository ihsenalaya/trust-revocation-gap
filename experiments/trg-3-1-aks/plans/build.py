"""Plan AKS prospectif. Imports de données vérifiés, code ancien jamais exécuté."""
import argparse
import csv
import hashlib
import io
import itertools
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

HISTORY = "76c01618f5ec49505b9accba4ce3d8e60745bc19"
PARENT = "19d3b7bb60a951c29bf20e89963715da3588b602"
P = "experiments/trg-kind-watch-25-20261229/"
E = "experiments/trg-3-1-ebpf-enforcement/"
G = "experiments/trg-3-1-ingressnightmare-blue-green/"
A = "experiments/trg-contre-audit-20261229/"
H = "experiments/trg-20261227t2140z-796b068/"
V = "experiments/trg-kind-verification-20261229-22/lecture/"
X = "experiments/trg-kind-verification-20261229-22/lecture/v2.2/trg-kind-20261228t1329z-3b4e2d1/"

# Épingles des fichiers bruts (y compris les fins de ligne). Pas de normalisation Git.
INPUTS = {
    "v11": (HISTORY, H + "protocol.yaml",
        "d078769edbe3898b3f60160a0d1775d85dc84d05", "92a99de708975dc80814ee51ebf30a5570d218e22875632a8bdc36e3c8f718c0"),
    "v10": (HISTORY, H + "inventory/protocol-v1.0.yaml",
        "795cb61d015564101778e4f7113fa99e1f03ef19", "1e2da9ff8bfb803388e8a11055b2a68ebee89d2959298f4f29e5233265fddfb3"),
    "v25": (HISTORY, P + "lecture/phase/acquisition/protocol.yaml",
        "0adb38de7c3a6f940a6b9d153396f5c046fe1b02", "a64ff735b0e19d05f5fb336a542ac5acad5503c2163419f211b333e0ff6fab01"),
    "coverage": (HISTORY, P + "lecture/bilan/coverage.csv",
        "5fd90cd8477b62f6e081d41d53402d0969c98abe", "ac50a6f2b1ad61e8ead69e9833a2a411c510b6f3c19d9ef42d84d5d087cb5bbe"),
    "attempts": (HISTORY, P + "lecture/bilan/attempts.csv",
        "388936b400ce7a61e3efb776712d8ab358325815", "ac74b215430f9930fb8b95030550d1a4bc5b74ad2091049d5149a160eec699fc"),
    "p2": (HISTORY, P + "lecture/export/acquisition/observations/plan.jsonl",
        "3fd88621d158a1ad5c21bf5cf6d8a795b3732cdc", "49052b524d2920f2a050e78589a74f757389ccba6d84488324e9f80d285df082"),
    "v22": (HISTORY, X + "protocol.yaml",
        "def528a3b182dcef6a15106b7cf5b37971458c8f", "dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b"),
    "remaining": (HISTORY, X + "plans/remaining.json",
        "105893d75ae9126b398dda2eece9d07e9f999b03", "0d22a12dc16def157c35411c08389aae2de708d628e97fe74cdfd99b3eff70c3"),
    "extras": (HISTORY, X + "plans/extras.json",
        "0b01c72f592697a726354508d677c5331f386cfd", "b554e1fc1ae9e18864c0c3536a18293e11934f266f326ca17f3723de08698eb4"),
    "runner": (HISTORY, X + "continuation/src/runner.py",
        "6de01d29d07ccf6959effa7d743177e4dd87c057", "da56c5984786fcb367d9a738faae8272da85c0194adb04bbf200362afb1a9004"),
    "v21": (HISTORY, X + "plans/protocol-2.1.yaml",
        "5af969130b8af76c534c1df1d26f6497d64ae743", "696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f"),
    "p5": (HISTORY, X + "continuation/src/p5.py",
        "bcf47e0eb2c73f026203fb48cce01e480ffc7dd0", "4f137ec634156563f6aca675d302735709318cbbedca0b3023159246b0abca2e"),
    "p2defs": (HISTORY, X + "continuation/src/p2.py",
        "5809a1b0c33a15226e639f8589d8185dad9158de", "03813f25e09d78faecce241d5647f6240977ed9ff5353eb69f83a09245c36864"),
    "p14defs": (HISTORY, X + "continuation/src/p14_trial.py",
        "66265b2693f957e5bdfd9b59eef14bf2956fdfc0", "d0cfb1df08dcc87a8479a7a8751fd62ec202b50a8f39d35f75d43e00512c20a6"),
    "p3defs": (HISTORY, X + "continuation/src/p3.py",
        "b39358aeb15ba3e425cef2350e515219064f7349", "97e836ff87d3b502b2cf8875d747122a767f53f30baf05593ef03d790a39de24"),
    "p5defs": (HISTORY, X + "continuation/src/p5_live.py",
        "43453ca8e82ecef1b91055b8a7ce85abac732081", "b6d4113a2a79213dd526162065713bf8b0bc91ec08603c784976a52c1d66a862"),
    "qual": (HISTORY, V + "export/qualifications.csv",
        "2a659fb3eff6458d1f4bc45fc2da7070b29fa1a3", "4b08c8bbf70b34393366f65f21d754fa46661381f6861725b0b3fc7230e31b26"),
    "supp": (HISTORY, V + "export/supplementary.csv",
        "4ed14fd65aa32e480337f00f1be65a9020925c01", "938be76ec33a92554e84e55713a00b67c24eb8605328cd025ccc0f230d8deafd"),
    "ebmd": (PARENT, E + "lecture/plans/PROTOCOL.md",
        "5797e8b4da51682bbf4d62e4793db82bdcb6c698", "3b8ece35eced395a113ca37db5bdf042bf480ab2669ec047d369a8a4f9ce433c"),
    "eb": (PARENT, E + "lecture/plans/protocol.json",
        "1fe754f1b2911782aea95bf0944657144ec6bab0", "0506eba145fb31f3c51b73e5fac7abe10e584be56733e9d0fbb97897013d4cd1"),
    "order": (PARENT, E + "lecture/plans/order.csv",
        "f1055fe82023fe42cb2eb92ffcc622ac5cdb96ab", "b770e87ae5ed0a450242a23e68966475d81f6cdeec51e2bd3072fb9a08b3e67a"),
    "bgmd": (PARENT, G + "PROTOCOL.md",
        "8b41e49eae47b0475199d8a0f474445e490e402a", "a04a901c7598f88a0ec29f115291da631f81242c251f0336e286ced26065c768"),
    "bg": (PARENT, G + "plans/protocol.json",
        "5fcba75159a066aa375041380b33e3361ca13fd5", "fc4c0fb0d11d586a9099d0d6bd5cc7b046b3e732b59fdb36b1ab851dfab951c9"),
    "bg_order": (PARENT, G + "plans/order.csv",
        "ba2833bb7feb5e63b41da8b501c6466af9f5f081", "d76aa5891833f88a6a73daea4e6897101c1fb7d36c816ef960d40d4deaca3f22"),
    "auditmd": (PARENT, A + "lecture/PLAN.md",
        "198d721985d00e9fe59946ebd752d4ad83718c72", "c63c8d2f8438c11f5233d584470ed6ba19efc0b862fa34ceb1fb1df368206405"),
    "audit": (PARENT, A + "lecture/protocol.json",
        "23c24a2ea4450a2b589959743a892c79dd553d53", "caf987a3bc5d60b3843261032a2406945922bcbb563225a9bead35b317d8b425"),
}
PROTOCOL = {"1.0": "v10", "1.1": "v11", "2.1-kind": "v21", "2.2-kind": "v22",
            "2.5-kind": "v25", "3.1": "eb", "3.1-bg": "bg"}
VERSION = "AKS-3.1-multi"
# Blocs au complet. Chaque couple contient les blocs historique d'abord puis final d'abord.
MATCH = {"p1": ((1,), (10,)), "p2": ((1,), (2,)), "p3": ((1,), (10,)),
         "p4": ((1, 13, 23), (2, 19, 30)), "p5": ((1, 26), (29, 30))}
NUMBER = {"qualification": 16, "historique_31": 420, "controle_origine": 39,
          "apparie_historique": 68, "pilote_31": 6, "principal_31": 144,
          "panne_31": 81, "temoin_panne_31": 81, "charge": 9,
          "bg_pilot": 2, "bg_nominal": 20, "bg_cold": 2, "bg_control": 10}
COLUMNS = ("version", "famille", "serie", "version_source")
COVER = COLUMNS + ("prevu", "tente", "recevable", "favorable", "defavorable", "censure",
                   "inconclusif", "restant", "non_resolu")


def check(ok, name):
    if not ok:
        raise ValueError(name)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def as_csv(rows, columns=None):
    rows = list(rows)
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=columns or list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def unique(items):
    result = {}
    for key, value in items:
        check(key not in result, "clé répétée")
        result[key] = value
    return result


def read_sources(root):
    root = Path(root).resolve(strict=True)
    records = {}
    for key, (commit, name, blob, digest) in INPUTS.items():
        path = root / commit / name
        check(path.resolve(strict=True) == path and path.is_file(), "source indirecte " + key)
        raw = path.read_bytes()
        check(sha(raw) == digest, "SHA256 " + key)
        git = b"blob " + str(len(raw)).encode() + b"\0" + raw
        check(hashlib.sha1(git, usedforsecurity=False).hexdigest() == blob, "objet Git " + key)
        text = raw.decode("utf-8")
        if name.endswith((".json", ".yaml")):
            records[key] = json.loads(text, object_pairs_hook=unique)
        elif name.endswith(".jsonl"):
            records[key] = [json.loads(r, object_pairs_hook=unique) for r in text.splitlines()]
        elif name.endswith(".csv"):
            records[key] = list(csv.DictReader(io.StringIO(text, newline=""), strict=True))
        else:
            records[key] = text
    return records


def contract_hash(version):
    return INPUTS[PROTOCOL[version]][3]


def historical_checks(d):
    h, x, p = d["v11"], d["v22"], d["v25"]
    check(h["main"] == d["v10"]["main"] and len(h["main"]) == 380, "versions 1.x")
    check(x["main"] == h["main"][184:] == p["main"] == d["remaining"], "reliquat")
    check(x["supplementary"] == p["supplementary"] == d["extras"], "compléments")
    check(x["p2"] == p["p2"] and h["P2"]["plan"] == d["p2"], "plan P2")
    check(x["parent_sha256"] == contract_hash("1.1") and
          x["previous_protocol_sha256"] == contract_hash("2.1-kind") and
          h["amendment"]["previous_sha256"] == contract_hash("1.0"), "filiation")
    check(d["audit"]["historical_main"] == 420 and d["audit"]["acquisition"] == HISTORY
          and d["eb"]["history"] == HISTORY, "périmètre du contre-audit")
    for item, raw in zip(p["p2"], d["p2"], strict=True):
        check(all(item[k] == v for k, v in raw.items()) and
              item["id"] == "p2-plan-%02d" % raw["trial"], "ordre P2")
    main = h["main"] + p["p2"]
    check(len(set(t["id"] for t in main)) == len(main) == 420, "unicité historique")
    check(Counter(t["exp"] for t in main) == dict(p1=10, p4=90, p2=40, p3=160, p5=120),
          "nombre historique")
    check(Counter(t["version"] for t in d["coverage"]) ==
          {"1.0": 147, "1.1": 37, "2.2-kind": 196, "2.5-kind": 40}, "strates")
    for t, row in zip(main, d["coverage"], strict=True):
        check(t["id"] == row["id"] and row["serie"] == t["exp"]
              and int(row["bloc"]) == t["block"] and row["protocole"] == contract_hash(row["version"])
              and t.get("placement", "") == row["placement"] and t.get("arm", "") == row["bras"],
              "concordance " + t["id"])
    by_id = {t["id"]: t for t in d["coverage"]}
    for index, (t, row) in enumerate(zip(d["extras"], d["supp"], strict=True), 1):
        parent = by_id[t["original"]]
        check(t["id"] == row["id"] and int(row["position"]) == index
              and row["linked"] == t["original"] and row["linked_version"] == parent["version"]
              and parent["tentative"] == t["original_attempt"] == row["linked_attempt"]
              and row["planned_protocol"] == contract_hash("2.2-kind"), "liaison contrôle")
    check(Counter(t["exp"] for t in d["extras"]) == dict(p1=1, p4=30, p3=4, p5=4), "39 contrôles")
    pilots = [t for t in d["attempts"] if t["stage"] == "pilot"]
    check([(t["trial"], t["p2"]) for t in pilots] ==
          [("1", "POLICY_BLOCK_OBSERVED"), ("4", "CONTROL_OK")] and
          all(t["protocol"] == contract_hash("2.5-kind") for t in pilots), "origines pilotes P2")
    return main


def p5_records(accelerated):
    # Transcription déterministe de p5.plan, aucune importation du banc.
    tag = "v2" if accelerated else "v1"
    rng = random.Random("trg.p5." + tag + ":20261227")
    result = []
    for budget in ((120, 180) if accelerated else (60, 120)):
        orders = [["PeriodicUniform", "Adaptive"], ["Adaptive", "PeriodicUniform"]] * 15
        rng.shuffle(orders)
        for i, order in enumerate(orders, 1):
            ident = ("p5v3" if accelerated else "p5") + "-%s-%02d" % (budget, i)
            events = []
            for level in ("High", "Medium", "Low"):
                for slot in range(1, 5):
                    key = f"{level.lower()}-{slot}"
                    offset = rng.randrange(10000, 28000) if accelerated else rng.randrange(30000, 130000)
                    events.append(dict(slot=key, criticality=level, event_id=ident+"-"+key, offset_ms=offset))
            pair = dict(pair_id=ident, budget_cpm=budget, order=order,
                        events=sorted(events, key=lambda x: x["offset_ms"]),
                        duration_s=72 if accelerated else 180)
            if accelerated:
                pair["warmup_ms"] = random.Random("trg.p5.shift:20261227:"+ident).randrange(4000)
            result.append(pair)
    rng.shuffle(result)
    return result


def qualifications(d):
    strategies = ("PeriodicUniform", "Adaptive")
    original = next(t for t in p5_records(False) if t["budget_cpm"] == 120)
    accelerated = p5_records(True)
    observed = [r["pair"] for r in d["v11"]["main"] if r["exp"] == "p5"]
    check(observed[::2] == observed[1::2] == accelerated, "reconstruction P5")
    tasks = [dict(id="p5-"+s.lower(), exp="p5", pair=original, strategy=s) for s in strategies]
    tasks += [dict(id="p4-"+p, exp="p4", profile=p, block=1) for p in ("grace0", "sigterm", "default")]
    tasks += [dict(id="p1-long", exp="p1", profile="grace0", block=1),
              dict(id="p3-wave", exp="p3", block=1, workers=1, size=10)]
    tasks += [dict(id=f"p3-ramp-{n}", exp="p3", block=1, size=n, workers=w)
              for n, w in [(20, 2), (40, 4), (80, 8)]]
    for b in (120, 180):
        pair = next(t for t in accelerated if t["budget_cpm"] == b)
        tasks.extend(dict(exp="p5", id=f"p5-cal-{b}-{s.lower()}", strategy=s, pair=pair)
                     for s in (strategies if b == 120 else strategies[::-1]))
    tasks += [d["v25"]["p2"][i] for i in (0, 3)]
    for item, raw in zip(tasks, d["qual"], strict=True):
        check(item["id"] == raw["trial"] and item["exp"] == raw["exp"], "qualification")
        version = "2.1-kind" if raw["protocol"] == contract_hash("2.1-kind") else "2.2-kind"
        check(contract_hash(version) == raw["protocol"], "version qualification")
        if item["exp"] == "p2":
            check(raw["status"] == "unrun", "pilote P2 dupliqué")
            version = "2.5-kind"
        yield item, version, raw["stage"]


def p5_window(t, stage):
    p = t["pair"]
    e = p["events"]
    if stage == "pilot":
        times = [u["offset_ms"] for u in e]
        events = [dict(u, offset_ms=3000 + int((u["offset_ms"]-min(times))*10000 /
                                               max(1, max(times)-min(times)))) for u in e]
        return dict(duration_s=30, warmup_ms=0, events=events)
    return dict(duration_s=p["duration_s"], warmup_ms=p["warmup_ms"],
                events=[] if stage == "calibration" else e)


def pick(values, keys):
    return {k: values[k] for k in keys}


def contracts(d):
    h = d["v11"]
    parent = d["v22"]["parent_amendment"]
    watch = d["v25"]["amendment"]
    native = {}
    for series, criticality, tau, degraded, untrusted, action in (
            ("p1", "Critical", 5, 3, 10, "evict"), ("p4", "Critical", 5, 3, 10, "evict"),
            ("p2", "Medium", 3, 15, 60, "quarantine"), ("p3", "Medium", 3, 15, 60, "evict")):
        native[series] = dict(
            schedulingStrategy="PeriodicUniform", criticality=criticality, stalenessBudget=f"{tau}s",
            sources=[dict(type="ControlledEvidence", degradedCeiling=f"{degraded}s",
                          untrustedCeiling="1m0s" if untrusted == 60 else f"{untrusted}s")],
            enforcementPolicy=dict(onRevoked=action, onDegraded="audit", onUntrusted="audit"))
    return {
        "commun": h["commun"], "parametres": native,
        "p1": dict(long=h["P1"], profiles=h["P4"]["profiles"], suivi_2=parent["P14"]),
        "p4": dict(base=h["P4"], suivi_2=parent["P14"]),
        "p2": dict(base=parent["P2"], v25=pick(watch, ("binding", "policy", "bracket", "network",
                                                        "classes", "watch", "clock", "plan"))),
        "p3": dict(base=h["P3"], suivi_2=parent["P3"], flux=d["v22"]["conditions_21"]["P3"],
                   stats80_s={"1.0": [8, 11], "1.1_et_apres": [20, 23]}),
        "p5": dict(base={k: v for k, v in h["P5"].items() if k != "calibration"},
                   suivi_2=parent["P5"], origine="fin monotone du premier relevé de métriques",
                   pilote="30s, événements projetés entre 3 et 13s", calibration="72s sans révocation"),
        "ebpf": pick(d["eb"], ("seed", "clock", "decisions", "traffic", "runtime",
                               "objectives", "faults", "main", "stats")),
        "charge": dict(conditions="multi-artefacts qualifié, même trafic ouvert sans reprise",
                       arms=d["eb"]["performance"]["treatments"], cpu_relative_max=.1),
        "bg": pick(d["bg"], ("seed", "identity", "versions", "duration_s", "pre_s", "post_min_s",
                             "traffic", "timing", "analysis", "scope", "controls")),
        "garde": dict(admis=False, en_cours_max=1, tranche_max=3, sauvegardes=2, seed_historique=20261227,
                      etat="non exécuté", profils="même version source et critères par paire",
                      horloge=d["eb"]["clock"], interdomaines_ns_max=5000000),
    }


# Une attente est un critère à contrôler, jamais une observation ni une imputation.
METRICS = {
    "p1": ("Quel travail continue après l’absence API ?", "PID initial, remplaçants, témoin sain",
           "Cinq flux, bornes API, CRI, activité Linux, retour et suivi long",
           "Arrêt durable attesté, ordre signé rapporté sans imposer de sens"),
    "p4": ("Quel est l’effet du profil de terminaison ?", "Triplet default, grace0, sigterm",
           "Présence API, CRI, Linux et stabilisation à 10, 45, 90 s, P1 court partagé",
           "Absence stable sans retour, contrastes par critère sans signe imposé"),
    "p2": ("La règle isole-t-elle uniquement la cible ?", "Serveur distinct et deux santés locales",
           "Quatre flux HTTP, cinq refus attribués, maintien puis cinq succès par flux",
           "POLICY_BLOCK_OBSERVED avec restauration"),
    "p3": ("Effet de la taille et de la concurrence ?", "Même bloc, workers 1, 2, 4, 8",
           "Vague, dernière confirmation, suivis, 5/10/30/60 s, file, CPU, RSS, coûts",
           "Vague convergée et vérifiée, couverture du suivi distincte"),
    "p5": ("Quel délai à coût comparable ?", "Même paire, stratégie opposée",
           "GET, compteurs, dépassements de τ, horizons 5/10/20/30 s par classe",
           "Détection et coût vérifiables, comparabilité seulement au niveau du budget complet"),
    "P2": ("Quand commence le refus stable ?", "Client et témoin, autres bras du triplet",
           "Huit flux TCP, T0 à T4, début et confirmation, fuites et récupération",
           "Refus soutenu sans fuite, C début commun ≤ 1 s, A descriptif sans T2"),
    "P14": ("Quel arrêt face au remplacement ?", "Remplacement à +2 s, objet autorisé, autres bras",
            "Cinq flux et admission, processus et service, stabilité 120 s, plafond 180 s",
            "Arrêt durable et aucun remplacement admis, requête effectivement observée"),
    "charge": ("Quel coût à travail identique ?", "Trois conditions, mêmes douze digests",
               "CPU cumulé, RSS, pic, API, file, débit, délais par classe, pertes",
               "Estimation exploratoire par bloc, surcoût CPU complet/base ≤ 10 %, base > 0"),
    "bg": ("Continuité et isolation peuvent-elles coexister ?", "Témoin HTTPS et bras de référence R",
           "T0–T4 par UID et chemin, disponibilité et flux long, admission, drain, fin Linux",
           "Aucune fuite, témoins maintenus, délais et retrait vérifiés selon le bras"),
}

FAULT_CHECK = {
    "503x2": "deux réponses 503, temporisation et convergence",
    "429-409": "429 puis 409, reprise, absence d'écriture sur une autre génération",
    "503-sustained": "503 pendant 30 s, alarme, borne du bail, rétablissement",
    "delete-owned": "retrait de l'objet possédé, détection et réparation",
    "collision": "homonyme étranger laissé intact, alarme",
    "controller-restart": "reprise vérifiée du contrôleur, sans retour à une décision périmée",
    "source-offline": "indisponibilité 30 s, alarme et refus borné",
    "stale-recreate": "recréation avec UID neuf, refus des décisions anciennes",
    "agent-crash": "arrêt après autorisation, lecture externe des pins et expiration",
    "controller-agent-partition": "partition contrôleur-agent 30 s et expiration autonome",
    "partition-then-agent-stop": "partition 30 s puis arrêt de l'agent pendant la coupure, preuve externe",
}
BG_CHECK = {
    "green-unavailable": "isolement de Blue sans réouverture malgré Green indisponible",
    "long-drain": "drain borné à 12 s et échéance absolue de 15 s",
    "agent-restart": "liaisons et continuité vérifiées indépendamment au redémarrage",
    "controller-restart": "aucune extension de l'exception après redémarrage",
    "stale": "message périmé rejeté",
    "recreate": "nouvelle identité protégée indépendamment",
    "evidence-loss": "perte détectée, aucun succès imputé",
    "client-error": "erreur client avérée conservée comme échec de disponibilité",
    "shared-label": "aucun élargissement par étiquette commune",
    "common-selector": "aucun dommage au témoin avec sélecteur commun",
}


def row(uid, version, family, series, origin, item, ref, pos, block, pair="", *, metrics=None,
        stage="", linked="", extra=None):
    question, control, measure, expected = metrics or METRICS[series]
    key = "ebpf" if series in ("P2", "P14") else series
    return dict(id=uid, version=version, famille=family, serie=series, version_source=origin,
                question=question, temoin=control, mesure=measure, verdict_attendu=expected,
                stimulus=item, contrat=key, bloc=str(block), paire=pair, source=ref, position_source=pos,
                protocole_sha256=contract_hash(origin), etape=stage, rattachement=linked,
                execution=extra or {}, statut_initial="NOT_RUN")


def historic(t, origin, family, pos, ref, stage="", paired=False):
    series = t["exp"]
    prefix = {"qualification": "qual-", "apparie_historique": "hist-"}.get(family, "")
    version = VERSION if family == "historique_31" else "AKS-historique-" + origin
    extra = dict(workers=t.get("workers", 1))
    metrics = list(METRICS[series])
    if series == "p2" and t["arm"] == "control":
        metrics[2:] = ["Quatre flux HTTP, cinq transmissions appariées sans refus", "CONTROL_OK"]
    if series == "p5":
        extra["window"] = p5_window(t, stage)
        if stage == "calibration":
            metrics[2:] = ["Coût à l'état TRUSTED, sans événement", "Budget mesurable et compteurs concordants"]
        if stage == "pilot":
            metrics[2:] = ["Fenêtre comprimée de 30 s, coûts et détection", "Instrumentation vérifiable"]
    if series in ("p1", "p4"):
        extra.update(suivi_s=60 if series == "p1" else 1, suivi_prolonge=origin.startswith("2."))
    if series == "p3" and t["size"] == 80:
        extra.update(stats_timeout_s=[8, 11] if origin == "1.0" else [20, 23])
    block = f"{family}-{series}-{t.get('block', pos)}"
    return row(prefix+t["id"], version, family, series, origin, t, ref, pos, block,
               "aks-"+t["id"] if paired else "", metrics=metrics, stage=stage,
               linked=t.get("original", ""), extra=extra)


def history_groups(d, main):
    for i, (t, origin, stage) in enumerate(qualifications(d), 1):
        yield [historic(t, origin, "qualification", i, "qual", stage)]
    for i, (t, raw) in enumerate(zip(main, d["coverage"], strict=True), 1):
        first, last = MATCH[t["exp"]]
        paired = t["block"] in first + last
        group = [historic(t, raw["version"], "historique_31", i, "coverage", "main", paired)]
        if paired:
            before = t["block"] in first
            group.insert(0 if before else 1,
                         historic(t, raw["version"], "apparie_historique", i, "coverage", "main", True))
        yield group
    extras = [historic(t, "2.2-kind", "controle_origine", i, "supp", "supplementary")
              for i, t in enumerate(d["extras"], 1)]
    for _, items in itertools.groupby(extras, lambda r: r["bloc"] if r["serie"] in ("p4", "p5") else r["id"]):
        yield list(items)


def enforcement_groups(d):
    p = d["eb"]
    check(p["seed"] == 310129 and p["faults"]["independent_repeats"] == 3 and
          p["faults"]["paired_control"] and p["performance"]["repeats"] == 3, "contrat 3.1")
    check(set((t["backend"], t["endpoint"]) for t in p["pilots"]) ==
          set(itertools.product("ABC", ("P2", "P14"))), "pilotes 3.1")
    for pos, t in enumerate(p["pilots"], 1):
        arm, ep = t["backend"], t["endpoint"]
        extra = dict(initial_worker=1, peer_or_replacement=2,
                     placement="inter" if ep == "P2" else "other", calibration_sur_deux_noeuds=True)
        yield [row(t["run"], "AKS-3.1-"+arm, "pilote_31", ep, "3.1", t, "eb", pos,
                   "pilote-"+ep+"-"+arm, extra=extra)]
    strata = defaultdict(list)
    for i in range(0, len(d["order"]), 3):
        triple = d["order"][i:i+3]
        first = triple[0]
        ep, block = first["endpoint"], first["block"]
        order = "".join(t["backend"] for t in triple)
        check(sorted(order) == list("ABC"), "bras")
        rows = []
        for slot, t in enumerate(triple, 1):
            check(t["order"] == order and int(t["slot"]) == slot and
                  all(t[k] == first[k] for k in ("block", "endpoint", "placement", "initial_worker",
                                                "peer_or_replacement", "action")), "triplet")
            rows.append(row(t["run"], "AKS-3.1-"+t["backend"], "principal_31", ep, "3.1", t,
                            "order", i+slot, "trg31-"+ep+"-"+block))
        strata[(ep, first["placement"], first["initial_worker"])].append(order)
        yield rows
    check(len(strata) == 8 and all(sorted(z) == ["".join(w) for w in itertools.permutations("ABC")]
                                   for z in strata.values()), "équilibre 3.1")
    f = p["faults"]
    check(set(FAULT_CHECK) == set(f["common"] + f["only_C"]), "pannes")
    combos = list(itertools.product(f["common"], "ABC")) + [(s, "C") for s in f["only_C"]]
    for repeat in range(1, 4):
        for pos, (fault, arm) in enumerate(combos, 1):
            pair = f"incident-{fault}-{arm}-{repeat}"
            w = 1 + (pos+repeat) % 2
            both = []
            for injected in (True, False):
                params = dict(scenario=fault, backend=arm, repetition=repeat, injection=injected,
                              initial_worker=w, peer_or_replacement=3-w, placement="inter",
                              observation_s=80, transition="T0", maintien_si_applicable_s=30)
                measures = ("Résilience face à "+fault+" ?", "Même stimulus, autre membre de la paire",
                            "Témoin, alarme, sécurité, disponibilité, bail, reprise, contrôle hors démon",
                            FAULT_CHECK[fault] if injected else "Révocation vérifiée sans incident")
                both.append(row(pair+("-test" if injected else "-temoin"), "AKS-3.1-"+arm,
                                "panne_31" if injected else "temoin_panne_31", "P2", "3.1", params,
                                "eb", pos, pair, pair, metrics=measures))
            yield both if (pos+repeat) % 2 == 0 else both[::-1]
    check(p["performance"]["treatments"] == ["base", "monitor", "full"], "charge")
    for block in (1, 2, 3):
        name = f"charge-{block}"
        yield [row(name+"-"+arm, "AKS-charge-"+arm, "charge", "charge", "3.1",
                   dict(condition=arm, block=block, duration_s=120, subjects=12, workers=1,
                        rate_per_subject_hz=4, retries=0, baseline="TRUSTED", budget_cpm=120,
                        strategy="PeriodicUniform", TCP="IPv4", modes=["new", "persistent"]),
                   "eb", i, name) for i, arm in enumerate(p["performance"]["treatments"], 1)]


def bluegreen_groups(d):
    p = d["bg"]
    check(p["seed"] == 311974 and set(p["controls"]) == set(BG_CHECK), "bras Blue-Green")
    rows = []
    for pos, t in enumerate(d["bg_order"], 1):
        kind, arm = t["stratum"], t["arm"]
        metrics = list(METRICS["bg"])
        if arm == "R":
            metrics[3] = "Référence sans refus différentiel, observation Blue à +15 s et clôture à +19 s"
        if kind == "control":
            metrics[3] = BG_CHECK[t["block"]]
        label = "bg-"+kind+"-"+t["block"]
        rows.append(row(t["id"], "AKS-bg-"+arm, "bg_"+kind, "bg", "3.1-bg", t,
                        "bg_order", pos, label, label if kind == "nominal" else "", metrics=metrics))
    orders = []
    for block, it in itertools.groupby(rows, key=lambda x: x["bloc"]):
        group = list(it)
        if group[0]["famille"] == "bg_nominal":
            orders.append("".join(t["stimulus"]["arm"] for t in group))
        yield group
    check(Counter(orders) == {"ER": 5, "RE": 5}, "ordres Blue-Green")


def scope(r):
    family = r["famille"]
    if family in ("historique_31", "apparie_historique"):
        family = "historique"
    if family in ("panne_31", "temoin_panne_31"):
        family = "pannes"
    return family, r["serie"] == "p2"


def allocate(groups):
    output = []
    last = None
    batch = occupied = 0
    for group in groups:
        check(1 <= len(group) <= 3 and len(set(map(scope, group))) == 1, "groupe incohérent")
        current = scope(group[0])
        if last != current or occupied + len(group) > 3:
            batch += 1
            occupied = 0
        for item in group:
            occupied += 1
            output.append(dict(item, ordre=len(output)+1, tranche=batch, rang=occupied))
        last = current
    return output


def paired(rows):
    by_key = defaultdict(list)
    for r in rows:
        if r["paire"]:
            by_key[r["paire"]].append(r)
    for key, pair in by_key.items():
        check(len(pair) == 2, "cardinal de paire")
        a, b = pair
        check(a["tranche"] == b["tranche"] and a["ordre"] + 1 == b["ordre"], "paire disjointe")
        family = a["famille"]
        if key.startswith("aks-"):
            check(a["stimulus"] == b["stimulus"] and a["execution"] == b["execution"]
                  and a["version_source"] == b["version_source"] and
                  {a["famille"], b["famille"]} == {"historique_31", "apparie_historique"},
                  "paramètres appariés")
            family = "apparie_historique"
        elif family == "bg_nominal":
            check({a["stimulus"]["arm"], b["stimulus"]["arm"]} == {"R", "E"}, "bras E/R")
        else:
            check(a["version"] == b["version"] and
                  dict(a["stimulus"], injection=None) == dict(b["stimulus"], injection=None)
                  and a["stimulus"]["injection"] != b["stimulus"]["injection"], "panne sans témoin")
            family = "panne_31"
        yield dict(paire=key, famille=family, premier=a["id"], second=b["id"], tranche=a["tranche"])


def validate(rows, d):
    check(len({r["id"] for r in rows}) == len(rows) == 898, "identifiants")
    check(Counter(r["famille"] for r in rows) == NUMBER, "dénominateurs")
    check([r["ordre"] for r in rows] == list(range(1, 899)), "ordre")
    batches = Counter(r["tranche"] for r in rows)
    check(list(batches) == list(range(1, 353)) and max(batches.values()) <= 3
          and [r["tranche"] for r in rows] == sorted(batches.elements()), "tranches")
    check(Counter(r["famille"] for r in paired(rows)) ==
          dict(apparie_historique=68, panne_31=81, bg_nominal=10), "paires")
    check(all(r["statut_initial"] == "NOT_RUN" and r["question"] and r["mesure"] and
              r["temoin"] and r["verdict_attendu"] for r in rows), "champs")
    for group, key, field in (("historique_31", "coverage", "id"), ("controle_origine", "supp", "id"),
                              ("principal_31", "order", "run")):
        check([r["id"] for r in rows if r["famille"] == group] == [r[field] for r in d[key]], "ordre " + key)
    check([r["id"] for r in rows if r["serie"] == "bg"] == [t["id"] for t in d["bg_order"]], "ordre BG")
    matches = [r for r in rows if r["famille"] == "apparie_historique"]
    check(sum(r["ordre"] < next(t["ordre"] for t in rows if t["id"] == r["stimulus"]["id"])
              for r in matches) == 34, "ordre des versions")
    groups = defaultdict(list)
    for r in matches:
        groups[r["serie"]].append(r["stimulus"])
    check(Counter(t["size"]*100+t["workers"] for t in groups["p3"]) ==
          Counter({s*100+w: 2 for s, w in itertools.product((10,20,40,80), (1,2,4,8))}), "factoriel P3")
    check({tuple(t["profile"] for t in group)
           for _, group in itertools.groupby(groups["p4"], lambda t: t["block"])} ==
          set(itertools.permutations(["default", "grace0", "sigterm"])), "ordres P4")
    check({(t["pair"]["budget_cpm"], t["pair"]["order"][0]) for t in groups["p5"]} ==
          set(itertools.product((120, 180), ("Adaptive", "PeriodicUniform"))), "ordres P5")
    check({t["placement"] for t in groups["p2"] if t["arm"] == "control"} == {"intra", "inter"},
          "témoins P2")


def make_plan(d):
    main = historical_checks(d)
    rows = allocate(itertools.chain(history_groups(d, main), enforcement_groups(d), bluegreen_groups(d)))
    validate(rows, d)
    return rows


def coverage(rows):
    # État initial exclusivement. Les justificatifs vivants sont gérés hors de la matrice gelée.
    counts = Counter(tuple(r[k] for k in COLUMNS) for r in rows)
    for key, n in sorted(counts.items()):
        yield dict(zip(COVER, key + (n, 0, 0, 0, 0, 0, 0, n, n), strict=True))


def lineage(rows):
    for r in rows:
        key = r["source"]
        source = INPUTS[key]
        yield dict(id=r["id"], ordre=r["ordre"], version=r["version"], famille=r["famille"],
                   version_source=r["version_source"], commit=source[0], fichier=source[1],
                   sha256=source[3], position=r["position_source"],
                   protocole_sha256=r["protocole_sha256"], id_source=r["stimulus"].get("id",
                   r["stimulus"].get("run", r["stimulus"].get("scenario", r["bloc"]))),
                   parent=r["rattachement"], paire=r["paire"],
                   stimulus_sha256=sha(encode(r["stimulus"]).encode()))


# Hypothèses de devis, jamais utilisées comme délais de coupure des instruments.
TIMES = {"p1": (25,180,15), "p2": (35,110,18), "p3": (60,73,28), "p4": (25,121,15),
         "p5": (45,78,20), "P2": (35,95,20), "P14": (35,180,20), "incident": (35,110,20),
         "charge": (45,120,20), "bg": (60,140,30)}


def budget(rows):
    groups = Counter()
    for r in rows:
        kind = "incident" if r["famille"] in ("panne_31", "temoin_panne_31") else r["serie"]
        a, b, c = TIMES[kind]
        if kind == "p5" and r["etape"] == "pilot":
            b = 30
        groups[(r["famille"], kind, a, b, c)] += 1
    for (family, unit, a, b, c), count in sorted(groups.items()):
        yield dict(famille=family, poste=unit, quantite=count, preparation_s=a, fenetre_s=b,
                   verification_s=c, total_s=(a+b+c)*count)
    count = len(set(r["tranche"] for r in rows))
    yield dict(famille="exploitation", poste="tranche", quantite=count, preparation_s=120,
               fenetre_s=0, verification_s=40, total_s=160*count)
    yield dict(famille="exploitation", poste="garde_et_cloture", quantite=1, preparation_s=10800,
               fenetre_s=0, verification_s=3600, total_s=14400)


def render(d):
    rows = make_plan(d)
    tables = {"plan.jsonl": "".join(encode(t)+"\n" for t in rows),
              "coverage.csv": as_csv(coverage(rows)), "pairs.csv": as_csv(paired(rows)),
              "lineage.csv": as_csv(lineage(rows)), "contracts.json": encode(contracts(d))+"\n",
              "budget.csv": as_csv(budget(rows)),
              "sources.csv": as_csv(dict(cle=k, commit=s, fichier=name, objet_git=oid, sha256=digest)
                                    for k, (s, name, oid, digest) in INPUTS.items())}
    return tables


def publish(dest, tables):
    root = Path(dest)
    root.mkdir(mode=0o700, exist_ok=False)
    lines = []
    for name in sorted(tables):
        raw = tables[name].encode("utf-8")
        with (root/name).open("xb") as file:
            file.write(raw)
        lines.append(sha(raw)+"  "+name+"\n")
    with (root/"SHA256SUMS").open("xb") as file:
        file.write("".join(lines).encode("ascii"))


def cli(args):
    if args == ["--sources"]:
        for commit, name, git, _ in INPUTS.values():
            print(commit, name, git, sep="\t")
        return
    parser = argparse.ArgumentParser(description="Reconstituer les seules allocations AKS")
    parser.add_argument("imports", type=Path)
    parser.add_argument("destination", type=Path)
    opts = parser.parse_args(args)
    check(not opts.destination.resolve().is_relative_to(opts.imports.resolve()), "sortie dans les imports")
    tables = render(read_sources(opts.imports))
    publish(opts.destination, tables)
    print("898 positions prévues, 352 tranches, aucune observation")


if __name__ == "__main__":
    cli(sys.argv[1:])

