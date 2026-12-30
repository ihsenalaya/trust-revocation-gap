# SPDX-License-Identifier: Apache-2.0
"""File prospective historique_31. Aucun départ ni reclassement de tentative.

Le bloc d'une série est l'unité d'ordonnancement. La première paire P5 passe
en tête, puis les autres blocs dans l'ordre de leur première apparition.
Les rangs initiaux du plan à 898 lignes restent intacts. Un bloc long impose
plusieurs tranches opérationnelles et chacune ses propres contrôles. Aucune
entrée de la file ne vaut autorisation, tentative ou résultat scientifique.
"""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import json
import os
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build
from src import p5

PRIMARY = "40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52"
HISTORY = "76c01618f5ec49505b9accba4ce3d8e60745bc19"
COVERAGE = "ac50a6f2b1ad61e8ead69e9833a2a411c510b6f3c19d9ef42d84d5d087cb5bbe"
FAMILY = "historique_31"
TREATMENT = "AKS-3.1-multi"
VERSIONS = {
    "1.0": "1e2da9ff8bfb803388e8a11055b2a68ebee89d2959298f4f29e5233265fddfb3",
    "1.1": "92a99de708975dc80814ee51ebf30a5570d218e22875632a8bdc36e3c8f718c0",
    "2.2-kind": "dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b",
    "2.5-kind": "a64ff735b0e19d05f5fb336a542ac5acad5503c2163419f211b333e0ff6fab01",
}
# Colonnes dans l'ordre de VERSIONS, source coverage.csv de la matrice AKS.
COUNTS = {"p1": (4, 1, 5, 0), "p2": (0, 0, 0, 40), "p3": (63, 15, 82, 0),
          "p4": (36, 9, 45, 0), "p5": (44, 12, 64, 0)}
WIDTH = {"p1": 1, "p2": 4, "p3": 16, "p4": 3, "p5": 2}
FIRST = "p5v3-120-07"
OFFSETS = [10790, 11933, 12033, 18604, 21978, 22335, 22869, 23563, 23872, 25464, 26820, 26864]

check, encode, sha = build.check, build.encode, build.sha


def _digest(obj):
    return sha(encode(obj).encode("utf-8"))


def _lines(rows):
    return "".join(encode(r) + "\n" for r in rows).encode("utf-8")


def _pairs():
    # Deux implémentations de la graine et confrontation au protocole ligne à ligne.
    check(sha((HERE / "src/p5.py").read_bytes()) == build.INPUTS["p5"][3], "instrument p5")
    pairs = p5.plan(seed=20261227, accelerated=True, preview60=False)
    check(encode(pairs) == encode(build.p5_records(True)), "tirage principal p5v3")
    check(len({q["pair_id"] for q in pairs}) == len(pairs) == 60, "paires P5")
    check(Counter((q["budget_cpm"], q["order"][0]) for q in pairs) ==
          {(b, s): 15 for b in (120, 180) for s in ("PeriodicUniform", "Adaptive")},
          "équilibre P5")
    first = pairs[0]
    check(first["pair_id"] == FIRST and first["order"] == ["Adaptive", "PeriodicUniform"]
          and first["budget_cpm"] == 120 and first["warmup_ms"] == 3109
          and [e["offset_ms"] for e in first["events"]] == OFFSETS, "origine P5")
    for pair in pairs:
        events = pair["events"]
        check(pair["duration_s"] == 72 and 0 <= pair["warmup_ms"] < 4000
              and set(pair["order"]) == {"PeriodicUniform", "Adaptive"}
              and len(events) == 12 and {e["slot"] for e in events} == set(p5.SLOTS)
              and all(10000 <= e["offset_ms"] < 28000 and e["criticality"] == p5.SLOTS[e["slot"]]
                      and e["event_id"] == pair["pair_id"] + "-" + e["slot"]
                      for e in events), "horaires P5")
    return pairs


def first_pair():
    """Manifeste de la première paire pour le rendu. La filiation exige p5_rows()."""
    return _pairs()[0]


def batch(start, stop, *, retry_sha256=None):
    """Sélection prospective, bornes inclusives. Ne donne pas droit au départ.

    Le contrôleur relit le reçu H31 des deux comptes et établit l'invalidité
    technique AVANT de passer son empreinte pour une reprise de la paire 1.
    Le SHA-256 seul permet le rendu de la recette, jamais son activation.
    Une session de trois paires au plus conserve une sous-tranche par paire.
    """
    check(type(start) is int and type(stop) is int and 1 <= start <= stop <= 60
          and stop - start < 3, "plage de rangs HC")
    if start == 1:
        check(isinstance(retry_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", retry_sha256)
              and retry_sha256 != "0"*64, "reçu de reprise H31 absent")
    else:
        check(retry_sha256 is None, "reprise H31 hors rang 1")
    return _pairs()[start-1:stop]


def _p5(row, pair, arm):
    t = row["stimulus"]
    strategy = pair["order"][arm]
    window = {k: pair[k] for k in ("duration_s", "warmup_ms", "events")}
    check(row["id"] == pair["pair_id"] + "-" + strategy.lower()
          and t["strategy"] == strategy and encode(t["pair"]) == encode(pair)
          and encode(row["execution"]["window"]) == encode(window)
          and row["execution"]["workers"] == t["workers"] == 1, "référence P5")
    budget = pair["budget_cpm"]
    uniform, adaptive = {120: (6, 9), 180: (4, 6)}[budget]
    tau = adaptive if strategy == "Adaptive" else uniform
    for level in ("High", "Medium", "Low"):
        spec = p5.settings(budget, strategy, level)
        check(spec == dict(criticality=level, schedulingStrategy=strategy, stalenessBudget=f"{tau}s",
                           sources=[dict(type="ControlledEvidence", degradedCeiling=f"{adaptive}s",
                                         untrustedCeiling="120s")],
                           enforcementPolicy=dict(onRevoked="audit", onDegraded="audit",
                                                  onUntrusted="audit")), "contrat ATA P5")


def _stratum(position):
    if position <= 147:
        return "1.0"
    if position <= 184:
        return "1.1"
    if position <= 380:
        return "2.2-kind"
    return "2.5-kind"


def _project(rows):
    check(len(rows) == len({r["id"] for r in rows}) == 420, "420 identités distinctes")
    check(build.HISTORY == HISTORY and build.INPUTS["coverage"][3] == COVERAGE
          and all(build.contract_hash(k) == v for k, v in VERSIONS.items()), "sources")
    pairs = _pairs()
    groups = defaultdict(list)
    counts, numbered = Counter(), Counter()
    for pos, r in enumerate(rows, 1):
        s, t = r["serie"], r["stimulus"]
        block, version = t["block"], _stratum(pos)
        check(r["id"] == t["id"] and s == t["exp"] == r["contrat"] and s in WIDTH
              and r["version"] == TREATMENT and r["famille"] == FAMILY
              and r["source"] == "coverage" and r["position_source"] == pos
              and r["version_source"] == version and r["protocole_sha256"] == VERSIONS[version]
              and r["etape"] == "main" and r["statut_initial"] == "NOT_RUN"
              and r["bloc"] == f"{FAMILY}-{s}-{block}", "identité historique " + str(pos))
        counts[s, version] += 1
        numbered[s] += 1
        expected, arm = divmod(numbered[s] - 1, WIDTH[s])
        check(block == expected + 1 and len(groups[r["bloc"]]) == arm, "ordre intra-série")
        if s == "p5":
            _p5(r, pairs[expected], arm)
        groups[r["bloc"]].append(dict(
            r, series_position=numbered[s], series_id=f"{s}-{numbered[s]:03d}",
            block_position=arm + 1, source_commit=HISTORY, source_sha256=COVERAGE,
            primary_sha256=PRIMARY, row_sha256=_digest(r), stimulus_sha256=_digest(t)))
    check({s: tuple(counts[s, v] for v in VERSIONS) for s in WIDTH} == COUNTS, "strates")
    lead = FAMILY + "-p5-1"
    out = []
    for bi, name in enumerate([lead] + [n for n in groups if n != lead], 1):
        group = groups[name]
        check(len(group) == WIDTH[group[0]["serie"]], "bloc incomplet")
        for r in group:
            out.append(dict(r, queue_block=bi, queue_position=len(out) + 1))
    check(len(out) == len(set(r["series_id"] for r in out)) == 420
          and len(groups) == 120 and [r["position_source"] for r in out[:2]] == [9, 10],
          "projection")
    for s in WIDTH:
        check([r["id"] for r in out if r["serie"] == s] == [r["id"] for r in rows if r["serie"] == s],
              "permutation dans " + s)
    return out


def _decode(raw):
    check(sha(raw) == PRIMARY, "SHA-256 du plan initial")
    all_rows = [json.loads(line, object_pairs_hook=build.unique) for line in raw.splitlines()]
    check(len(all_rows) == 898 and raw == _lines(all_rows), "sérialisation du plan initial")
    return [r for r in all_rows if r["famille"] == FAMILY]


def queue():
    """Relire les 898 références à chaque appel, sans accès distant."""
    path = HERE / "primary.jsonl"
    check(path.is_file() and not path.is_symlink() and path.stat().st_size <= 8 << 20,
          "absence du plan primaire")
    return _project(_decode(path.read_bytes()))


def p5_rows(block=1):
    """Le bloc est le rang 1..60 du tirage, distinct du suffixe du pair_id."""
    check(type(block) is int and 1 <= block <= 60, "rang P5")
    rows = [r for r in queue() if r["bloc"] == f"{FAMILY}-p5-{block}"]
    check(len(rows) == 2 and rows[0]["version_source"] == rows[1]["version_source"]
          and rows[1]["queue_position"] == rows[0]["queue_position"] + 1,
          "paire hors file")
    return rows


def _check_sources(rows, data):
    """Double correspondance de la ligne CSV à son stimulus dans le bon contrat."""
    sources = {"1.0": data["v10"]["main"], "1.1": data["v11"]["main"],
               "2.2-kind": data["v22"]["main"], "2.5-kind": data["v25"]["p2"]}
    base = {"1.0": 0, "1.1": 0, "2.2-kind": 184, "2.5-kind": 380}
    for pos, (row, old) in enumerate(zip(rows, data["coverage"], strict=True), 1):
        v = old["version"]
        t = sources[v][pos - 1 - base[v]]
        check(row["id"] == old["id"] == t["id"] and row["serie"] == old["serie"] == t["exp"]
              and row["version_source"] == v == _stratum(pos)
              and row["protocole_sha256"] == old["protocole"] == VERSIONS[v]
              and int(old["bloc"]) == t["block"] and encode(row["stimulus"]) == encode(t),
              "filiation à la position " + str(pos))
    # Les anciens résultats et identifiants de tentative ne sont pas recopiés.
    from src import p5_live
    check(sha((HERE / "src/p5_live.py").read_bytes()) == build.INPUTS["p5defs"][3],
          "instrument de mesure")
    for row in rows:
        if row["serie"] == "p5":
            pair = row["stimulus"]["pair"]
            seconds, events = p5_live.schedule(pair, False, False)
            window = dict(duration_s=seconds, warmup_ms=pair["warmup_ms"], events=events)
            check(encode(window) == encode(row["execution"]["window"]), "fenêtre principale")


def _negative_checks(raw, rows):
    """Régressions exécutées par la recette ACR avant le gel de l'image."""
    from copy import deepcopy

    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("altération admise")

    for bounds in ((0, 1), (1, 1), (True, 1), (2, 1), (2, 5), (59, 61)):
        reject(batch, *bounds)
    check(batch(2, 4) == _pairs()[1:4] and batch(60, 60) == _pairs()[-1:], "sélection HC")
    reject(_decode, raw + b"\n")
    reject(_project, rows[:-1])
    reject(_project, [rows[1], rows[0], *rows[2:]])
    for field, value in (("id", rows[9]["id"]), ("version_source", "1.1"),
                         ("protocole_sha256", VERSIONS["2.2-kind"]), ("famille", "apparie_historique")):
        bad = rows.copy()
        bad[8] = dict(rows[8], **{field: value})
        reject(_project, bad)
    for field in ("strategy", "warmup_ms", "offset_ms"):
        bad = rows.copy()
        bad[8] = deepcopy(rows[8])
        t = bad[8]["stimulus"]
        if field == "strategy":
            t["strategy"] = "PeriodicUniform"
        elif field == "warmup_ms":
            t["pair"]["warmup_ms"] += 1
        else:
            bad[8]["execution"]["window"]["events"][0]["offset_ms"] += 1
        reject(_project, bad)


def _import(directory):
    """Import ACR des seules entrées publiques épinglées. Ni branche ni jeton."""
    import import_sources
    from concurrent.futures import ThreadPoolExecutor
    from http.client import HTTPException
    import time

    inventory = import_sources.source_list()
    check(inventory == build.INPUTS, "inventaire des sources")

    def get(item):
        commit, name, oid, digest = item
        dest = directory / commit / name
        check(dest.resolve().is_relative_to(directory.resolve()), "chemin invalide")
        for attempt in range(3):
            try:
                raw = import_sources.receive(commit, name)
                break
            except (OSError, HTTPException, ValueError):
                if attempt == 2:
                    raise
                time.sleep(2**attempt)
        import_sources.verify(raw, oid, digest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as file:
            file.write(raw)

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(get, inventory.values()))
    return build.read_sources(directory)


def _freeze(dest):
    from tempfile import TemporaryDirectory
    check(os.name == "posix" and os.environ.get("TRG_PLAN_IMPORT_AZURE") == "1"
          and dest == HERE / "primary.jsonl" and not dest.exists(), "réservé au build ACR")
    with TemporaryDirectory(prefix="h31-") as tmp:
        data = _import(Path(tmp))
        raw = _lines(build.make_plan(data))
        rows = _decode(raw)
        _check_sources(rows, data)
        _project(rows)
        _negative_checks(raw, rows)
    # Les sources brutes quittent l'étape ACR. Conserver uniquement le plan dérivé.
    with dest.open("xb") as file:
        file.write(raw)
    dest.chmod(0o444)


def main():
    parser = argparse.ArgumentParser(description="Filiation historique_31 sans acquisition")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--freeze", type=Path, help="build ACR seulement, /p5/primary.jsonl")
    mode.add_argument("--check", action="store_true", help="contrôle hors ligne")
    mode.add_argument("--jsonl", action="store_true", help="file complète, sortie Azure privée")
    args = parser.parse_args()
    if args.freeze:
        _freeze(args.freeze)
    rows = queue()
    if args.jsonl:
        sys.stdout.buffer.write(_lines(rows))
        return
    check(rows[:2] == p5_rows(1) and rows[0]["stimulus"]["pair"] == first_pair(), "première paire")
    print(encode(dict(schema="trg.aks.hc.queue/1", primary_sha256=PRIMARY,
                      queue_sha256=sha(_lines(rows)), family=FAMILY, version=TREATMENT,
                      positions=len(rows), blocks=len({r["bloc"] for r in rows}),
                      first=[dict(id=r["id"], order=r["ordre"], source=r["position_source"],
                                  version_source=r["version_source"], row_sha256=r["row_sha256"],
                                  stimulus_sha256=r["stimulus_sha256"]) for r in rows[:2]],
                      starts=0)))


if __name__ == "__main__":
    main()

