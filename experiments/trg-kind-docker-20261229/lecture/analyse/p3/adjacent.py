#!/usr/bin/env python3
"""Contrastes P3 pour la synthèse publique complète. Python 3.10+, bibliothèque standard."""
import argparse
import csv
from decimal import Decimal as D
from fractions import Fraction
from functools import lru_cache
from itertools import product
from math import comb
from pathlib import Path
from random import Random
from statistics import median

SIZES = (10, 20, 40, 80)
WORKERS = (1, 2, 4, 8)
BLOCKS = tuple(range(1, 11))
HORIZONS = (5, 10, 30, 60)
TIME = 'convergence_s'
METRICS = (TIME,) + tuple(f'rate_{h}s' for h in HORIZONS)
STRATA = ('cumul', 'historique', 'reprise')
SELECTIONS = ('first', 'strict', 'slots')
REPLICATES, SEED = 5000, 20261227


def check(ok, message):
    if not ok:
        raise ValueError(message)


def table(src, name):
    path = src / f'rq5-{name}.csv'
    check(path.is_file() and not path.is_symlink(), 'Table publique absente ou lien symbolique.')
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def selected(wave, selection):
    return selection == 'slots' or (wave['first'] == 'True' and
            (selection == 'first' or wave['follow_all_3s'] == 'True'))


def validate_tables(src, waves):
    """Refuser une synthèse incomplète ou une définition de population différente."""
    cells = {}
    for st, sel, size, workers in product(STRATA, SELECTIONS, SIZES, WORKERS):
        if st == 'cumul' and sel == 'strict':
            continue  # La synthèse d'origine ne publie ce sous-ensemble que par série.
        all_w = [waves[b, size, workers] for b in BLOCKS
                 if st == 'cumul' or waves[b, size, workers]['stratum'] == st]
        cells[st, sel, size, workers] = all_w, [w for w in all_w if selected(w, sel)]
    todo = set(cells)
    for r in table(src, 'cells'):
        k = r['stratum'], r['selection'], int(r['size']), int(r['workers'])
        check(k in todo, 'Cellule imprévue ou dupliquée.')
        todo.remove(k)
        full, eligible = cells[k]
        check(int(r['planned']) == int(r['started']) == len(full)
              and int(r['first_invalid']) == sum(w['first'] == 'False' for w in full)
              and int(r['analysed']) == len(eligible)
              and int(r['subjects']) == len(eligible) * k[2], 'Effectifs incohérents.')
    check(not todo, 'Cellule absente.')
    todo = set(product(cells, HORIZONS))
    for r in table(src, 'horizons'):
        k = r['stratum'], r['selection'], int(r['size']), int(r['workers'])
        h = int(r['horizon_s'])
        check((k, h) in todo, 'Horizon imprévu ou dupliqué.')
        todo.remove((k, h))
        full, eligible = cells[k]
        check(int(r['waves']) == len(eligible)
              and int(r['confirmed']) == sum(int(w[f'c{h}']) for w in eligible)
              and int(r['observed']) == k[2] * len(eligible)
              and int(r['unknown']) == k[2] * (len(full) - len(eligible)),
              'Dénominateur ou confirmations incohérents.')
    check(not todo, 'Horizon absent.')


def validate_controls(src, waves):
    expected = dict(zip(('S01', 'S02', 'S03', 'S04'),
                        ((1, 20, 1), (1, 80, 1), (2, 80, 2), (3, 80, 4))))
    controls = table(src, 'controles')
    for r in controls:
        k = tuple(int(r[f]) for f in ('block', 'size', 'workers'))
        check(expected.pop(r['control'], None) == k, 'Contrôle absent ou mal identifié.')
        w = waves[k]
        check(w['stratum'] == 'historique'
              and D(w[TIME]) == D(r['historical_convergence_s'])
              and all(w[f'c{h}'] == r[f'historical_confirmed_{h}s'] for h in HORIZONS),
              'Contrôle substitué à la mesure initiale.')
    check(not expected, 'Les quatre contrôles ne sont pas tous publiés.')
    return controls


def read_public(src):
    waves = {}
    for w in table(src, 'waves'):
        key = tuple(int(w[k]) for k in ('block', 'size', 'workers'))
        check(key not in waves, 'Vague dupliquée.')
        check((w['stratum'], w['version']) in
              (('historique', '1.0'), ('historique', '1.1'), ('reprise', '2.2')),
              'Série ou version non reconnue.')
        check(all(w[f] in ('True', 'False') for f in ('first', 'follow_pods_3s', 'follow_all_3s'))
              and (w['follow_all_3s'] == 'False' or w['follow_pods_3s'] == 'True'),
              'Indicateur de suivi manquant ou incohérent.')
        counts = [int(w[f'c{h}']) for h in HORIZONS]
        check(w['status'] == 'ok' and D(w[TIME]).is_finite() and D(w[TIME]) >= 0
              and int(w['observation_gaps_unconfirmed']) == 0
              and 0 <= counts[0] and counts == sorted(counts)
              and counts[-1] == int(w['verified']) == key[1],
              'Censure ou mesure incomplète, réexaminer les définitions avant analyse.')
        waves[key] = w
    check(set(waves) == set(product(BLOCKS, SIZES, WORKERS)), 'Plan incomplet ou inattendu.')
    validate_tables(src, waves)
    return waves, validate_controls(src, waves)


def pair_rows(waves):
    for sel, size, lo, b in product(SELECTIONS, SIZES, WORKERS[:-1], BLOCKS):
        hi = 2 * lo
        x, y = waves[b, size, lo], waves[b, size, hi]
        same_stratum = x['stratum'] == y['stratum']
        if sel != 'slots' and any(w['first'] != 'True' for w in (x, y)):
            reason = 'unknown_first'  # La version de la relance ne renseigne pas celle de la tentative absente.
        elif not same_stratum or x['version'] != y['version']:
            reason = 'cross_version'
        elif not (selected(x, sel) and selected(y, sel)):
            reason = 'short_follow'
        else:
            reason = 'paired'
        row = dict(selection=sel, stratum=x['stratum'] if same_stratum else 'mixed',
                   block=b, size=size, from_workers=lo, to_workers=hi,
                   from_slot_version=x['version'], to_slot_version=y['version'],
                   from_first=x['first'], to_first=y['first'], eligibility=reason)
        row.update(dict.fromkeys(METRICS))
        if reason == 'paired':
            row[TIME] = D(y[TIME]) - D(x[TIME])
            for h in HORIZONS:
                row[f'rate_{h}s'] = (D(y[f'c{h}']) - D(x[f'c{h}'])) / size
        yield row


@lru_cache(maxsize=None)
def median_ranks(n):
    """Rééchantillonner des blocs entiers, calculer les deux rangs centraux de chaque tirage."""
    rng = Random(SEED + n)
    draws = []
    for _ in range(REPLICATES):
        sample = sorted(rng.randrange(n) for _ in range(n))
        draws.append((sample[(n - 1) // 2], sample[n // 2]))
    return draws


def interval(values):
    if len(values) < 2:
        return None, None
    values = sorted(values)
    draws = sorted((values[i] + values[j]) / 2 for i, j in median_ranks(len(values)))
    def percentile(q):
        pos = D(q) * (len(draws) - 1)
        i = int(pos)
        return draws[i] + (pos - i) * (draws[i + 1] - draws[i])
    return percentile('0.025'), percentile('0.975')


def sign_p(pos, neg):
    n = pos + neg
    tail = sum(comb(n, k) for k in range(min(pos, neg) + 1))
    return min(Fraction(1), Fraction(2 * tail, 2**n))


def largest_p(pos, neg, unknown):
    # Une vague invalide ne livre aucun signe. Autoriser les deux sens et les égalités.
    return max(sign_p(pos + i, neg + j) for i in range(unknown + 1)
               for j in range(unknown + 1 - i))


def holm(rows, key, out):
    p = Fraction(0)
    for i, row in enumerate(sorted(rows, key=lambda x: x[key])):
        p = max(p, min(Fraction(1), row[key] * (len(rows) - i)))
        row[out] = p


def summarize(pairs):
    results = []
    for st, sel, size, lo in product(STRATA, SELECTIONS, SIZES, WORKERS[:-1]):
        group = [r for r in pairs if r['selection'] == sel and r['size'] == size
                 and r['from_workers'] == lo and (st == 'cumul' or r['stratum'] == st)]
        usable = [r for r in group if r['eligibility'] == 'paired']
        def blocks(reason):
            return [r['block'] for r in group if r['eligibility'] == reason]
        unknown = len(blocks('unknown_first'))
        for m in METRICS:
            vals = [r[m] for r in usable]
            pos, neg = sum(x > 0 for x in vals), sum(x < 0 for x in vals)
            low, high = interval(vals)
            row = dict(stratum=st, selection=sel, size=size, from_workers=lo, to_workers=2 * lo,
                       metric=m, candidates=len(group), n=len(vals), unknown_first=unknown,
                       cross_version=len(blocks('cross_version')), short_follow=len(blocks('short_follow')),
                       paired_blocks=' '.join(map(str, blocks('paired'))),
                       median=median(vals) if vals else None, ci95_low=low, ci95_high=high,
                       negative=neg, positive=pos, ties=len(vals) - pos - neg, p_sign=None,
                       p_holm_15=None, p_holm_3_by_metric=None,
                       p_sign_unknown_upper=None, p_holm_15_unknown_upper=None)
            if st == 'cumul' and sel == 'first':
                check(vals, 'Aucune paire disponible pour un test de la famille principale.')
                row['p_sign'] = sign_p(pos, neg)
                row['p_sign_unknown_upper'] = largest_p(pos, neg, unknown)
            results.append(row)
    for size in SIZES:
        family = [r for r in results if r['size'] == size and r['p_sign'] is not None]
        check(len(family) == 15, 'Famille statistique incomplète.')
        holm(family, 'p_sign', 'p_holm_15')
        holm(family, 'p_sign_unknown_upper', 'p_holm_15_unknown_upper')
        for metric in METRICS:
            subset = [r for r in family if r['metric'] == metric]
            holm(subset, 'p_sign', 'p_holm_3_by_metric')
    return results


def fr(v, places=2):
    if v and not round(float(v), places):
        places += 1
    return f'{float(v):.{places}f}'.replace('.', ',').replace('-', '−')


def report(waves, controls, rows):
    main = [r for r in rows if r['p_sign'] is not None]
    idx = {(r['size'], r['from_workers'], r['metric']): r for r in main}
    times = [r for r in main if r['metric'] == TIME]
    first = sum(w['first'] == 'True' for w in waves.values())
    unknown = sum(r['unknown_first'] for r in times)
    inter = sum(r['cross_version'] for r in times)
    def coverage(sel):
        return sum(r['n'] for r in rows if r['metric'] == TIME
                   and r['selection'] == sel and r['stratum'] == 'cumul')
    lines = ['# RQ5 · Comparaisons entre niveaux de concurrence adjacents', '']
    sig = [r for r in main if r['p_holm_15'] <= Fraction(1, 20)]
    if not sig:
        lines += ['Aucun contraste ne franchit le seuil ajusté de 5 %.', '']
    for r in sig:
        size, lo, m = r['size'], r['from_workers'], r['metric']
        name = 'convergence' if m == TIME else 'proportion confirmée à ' + m[5:-1] + ' s'
        factor, unit = (1, 's') if m == TIME else (100, 'points')
        lines += [f"**À {size} artefacts, le passage de {lo} à {2 * lo} workers donne une différence "
                  f"médiane de {fr(r['median'] * factor)} {unit} pour la {name}** sur {r['n']} paires "
                  f"(p ajusté = {fr(r['p_holm_15'], 5)}).", '']
    lines += [
        f"Sur {len(main)} contrastes répartis en quatre familles, {len(sig)} franchissent le seuil ajusté de 5 %."
        if len(sig) != 1 else f"Un seul des {len(main)} contrastes franchit le seuil ajusté de 5 % dans sa famille.",
        '',
        f"Les {first} premières tentatives exploitables fournissent {coverage('first')} paires sur "
        f"{sum(r['candidates'] for r in times)}. Les {len(waves) - first} premières tentatives invalides "
        f"laissent {unknown} paires indéterminées. Les {inter} paires entre versions différentes sont écartées. "
        f"Les pilotes et les {len(controls)} contrôles indépendants restent hors de ces calculs.",
        '',
        "On soustrait la mesure initiale de celle au niveau supérieur, à taille, bloc et "
        "version identiques. Une durée négative indique une convergence plus rapide. La durée va de la première "
        "publication à la dernière vérification de la vague. Les proportions se calculent depuis la publication "
        "de chaque artefact. Le tableau donne les médianes des différences et le p ajusté de la durée.",
        '',
        '| Taille | Workers | Paires | Δ durée (s) | IC à 95 % (s) | p de Holm | Δ à 10 s (points) |',
        '|---:|:---:|---:|---:|---:|---:|---:|']
    for r in times:
        size, lo = r['size'], r['from_workers']
        rate = idx[size, lo, 'rate_10s']['median']
        ci = '—' if r['n'] < 2 else f"[{fr(r['ci95_low'])} à {fr(r['ci95_high'])}]"
        lines.append(f"| {size} | {lo} → {2 * lo} | {r['n']} | {fr(r['median'])} | {ci} | "
                     f"{fr(r['p_holm_15'], 5)} | {fr(rate * 100)} |")
    count = f'{REPLICATES:,}'.replace(',', ' ')
    lines += ['', "Le test exact bilatéral des signes exclut les égalités (p = 1 si toutes les différences sont "
              "nulles). Pour appliquer Holm à taille fixée, nous avons regroupé les trois transitions et les cinq "
              "critères, soit la convergence et les proportions à 5, 10, 30 et 60 s. Ce choix de 15 tests par taille "
              "précise l’avenant lors de l’analyse. La correction ne couvre ni les autres tailles, ni les comparaisons "
              "directes de 1 à 8 workers, ni les lectures successives. Les IC percentiles ponctuels reposent sur "
              f"{count} tirages avec remise de blocs entiers dans chaque contraste. Les effectifs restent faibles.",
              '',
              f"Exiger au moins trois secondes sur les trois flux laisse {coverage('strict')} paires de premières "
              f"tentatives. Avec les relances, sans ce filtre et sans double compte, on obtient {coverage('slots')}. "
              "Les règles de clôture diffèrent selon la série. Les CSV détaillent les deux séries, ces sensibilités, "
              "les taux en fractions et chaque exclusion. Ils donnent aussi une borne haute du p ajusté en autorisant "
              "tout signe pour les paires indéterminées et, séparément, une correction limitée aux trois transitions "
              "de chaque critère à titre exploratoire.", '']
    return '\n'.join(lines)


def save(path, records):
    with path.open('x', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=tuple(records[0]), lineterminator='\n')
        writer.writeheader()
        for row in records:
            writer.writerow({k: float(v) if isinstance(v, Fraction) else
                             format(v, 'f') if isinstance(v, D) else v for k, v in row.items()})


def run(src, dest):
    check(not dest.is_symlink(), 'Destination invalide.')
    src, dest = src.resolve(), dest.resolve()
    check(src != dest and src not in dest.parents, 'Destination extérieure à la synthèse requise.')
    waves, controls = read_public(src)
    pairs = list(pair_rows(waves))
    rows = summarize(pairs)
    text = report(waves, controls, rows)
    dest.mkdir(mode=0o700, exist_ok=False)
    save(dest / 'rq5-adjacent.csv', rows)
    save(dest / 'rq5-adjacent-pairs.csv', pairs)
    with (dest / 'RQ5-adjacent.md').open('x', encoding='utf-8', newline='\n') as f:
        f.write(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('synthese', type=Path, help='Répertoire public RQ5 complet')
    parser.add_argument('destination', type=Path, help='Nouveau répertoire à créer')
    args = parser.parse_args()
    try:
        run(args.synthese, args.destination)
    except FileExistsError:
        parser.error('La destination existe déjà.')
    except ValueError as exc:
        parser.error(str(exc) if type(exc) is ValueError and str(exc).endswith('.') else 'Données invalides.')
    except (OSError, KeyError, ArithmeticError, csv.Error):
        parser.error('Données publiques inaccessibles ou invalides.')


if __name__ == '__main__':
    main()
