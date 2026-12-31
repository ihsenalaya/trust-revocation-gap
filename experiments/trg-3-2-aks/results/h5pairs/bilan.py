"""Cumul descriptif des paires publiées, avec rejeu public natif avant lecture."""
import argparse
import csv
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from statistics import median
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
RESULTS = HERE.parent
READERS = LAB / 'neuvector/http05'
ARMS = ('TRG32', 'NeuVector')
GRADES = ('PASS', 'FAIL', 'CENSORED', 'INCONCLUSIVE')
EDITIONS = {'h5r': ('retry/check.py', '--pairs'), 'h5m': ('retry/equal/match.py', 'review', '--pair'),
            'h5': ('pool/review.py', '--pairs')}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def paths(n):
    # The mixed pair H5X and the qualification folders are never candidates.
    editions = ('h5r',) if n in (1, 8) else ('h5m',) if n == 2 else ('h5', 'h5m')
    for phase in editions:
        folder = RESULTS / ('nominal05' + phase[2:])
        file = folder / f'{phase}-{n:02}.csv'
        if file.exists() or file.with_name(file.stem + '-delays.csv').exists():
            require(not file.is_symlink() and not folder.is_symlink(), 'lien inattendu')
            yield phase, file


def read_pair(n, phase, file):
    reader, *args = EDITIONS[phase]
    if n == 8 and phase == 'h5r':
        reader, *args = ('retry/rescue8/match08.py', 'review', '--pair')
    raw = file.read_bytes()
    result = subprocess.run([sys.executable, '-I', '-B', str(READERS / reader), *args, str(n),
                             '--out', str(file.parent), '--public', '--check'], capture_output=True)
    require(result.returncode == 0, f'rejeu public refusé pour {file.name}')
    require(file.read_bytes() == raw and (file.parent / (file.name + '.sha256')).read_bytes() ==
            (sha256(raw).hexdigest() + '  ' + file.name + '\n').encode(), 'empreinte CSV')
    rows = list(csv.DictReader(raw.decode().splitlines(), strict=True))
    require(len(rows) == 2 and {r['arm'] for r in rows} == set(ARMS), 'paire incomplète')
    for j, r in enumerate(rows, 1):
        require(r['run'] == f'nv32h-{n:02}-{j}-{phase}' and r['phase'] == phase and
                r['pair'] == str(n) and r['order'] == str(j) and r['counted_in_edition'] == 'True' and
                r['counted'] == 'False' and r['verdict'] in GRADES and r['attribution'] == 'INCONCLUSIVE',
                'identité ou périmètre')
    return {r['arm']: r for r in rows}


def collect(final=False):
    pairs, used = {}, set()
    for n in range(1, 9):
        choices = list(paths(n))
        require(len(choices) <= 1, f'deux éditions au rang {n:02}')
        if not choices:
            continue
        phase, file = choices[0]
        pair = read_pair(n, phase, file)
        for r in pair.values():
            for field in ('raw_sha256', 'projection_sha256'):
                require(r[field] not in used, 'preuve réutilisée')
                used.add(r[field])
        pairs[n] = (phase, file, pair)
    require(pairs and (not final or len(pairs) == 8), 'couverture insuffisante')
    return pairs


def bounds(group, key):
    # Difference of intervals, never difference of the two lower bounds.
    deltas = []
    for pair in group:
        left, right = (pair[a] for a in ARMS)
        lo, hi = key + '_lo_ns', key + '_hi_ns'
        if any(r['verdict'] == 'INCONCLUSIVE' or not r[lo] or not r[hi] for r in pair.values()):
            continue
        deltas.append((int(right[lo]) - int(left[hi]), int(right[hi]) - int(left[lo])))
    if not deltas:
        return f'— (0/{len(group)})'
    a, b = (median(v) for v in zip(*deltas))
    return f'[{int(a//10**6):+}, {-int(-b//10**6):+}] ({len(deltas)}/{len(group)})'


def fmt(x, factor, delta=False):
    return format(x/factor, '+.3f' if delta else '.3f').replace('.', ',')


def losses(rows, key):
    ok = sum(int(r[f'{key}_{k}_ok']) for r in rows for k in ('before', 'during', 'after'))
    total = 320 * len(rows)
    return f'{total-ok}/{total}'


def report(pairs):
    groups = defaultdict(list)
    lines = ['# HTTP05 sur AKS, comparaisons par paire', '',
             f'**{len(pairs)}/8 paires vérifiées publiquement**, soit {2*len(pairs)}/16 bras. '
             'Chaque rang contribue au plus une fois. H5X, les qualifications et les tentatives interrompues restent hors décompte.',
             '', '| Rang | Édition | Signal | Placement | Premier bras | Verdict TRG32 | Verdict NeuVector | Délais |',
             '|---|---|---|---|---|---|---|---|']

    def row(*fields):
        lines.append('| ' + ' | '.join(map(str, fields)) + ' |')

    for n, (edition, file, pair) in pairs.items():
        first = min(pair.values(), key=lambda r: int(r['order']))
        signal = 'Retrait' if first['stimulus'] == 'quarantine' else 'Témoin'
        group = (edition.upper(), signal, first['placement'])
        groups[group].append(pair)
        ref = '../' + file.parent.name + '/' + file.stem
        row(f'[{n:02}]({ref}.csv)', *group, first['arm'], *(pair[a]['verdict'] for a in ARMS),
            f'[CSV]({ref}-delays.csv)')
    lines += ['', '## Continuité et coûts par bras', '',
              '| Édition | Signal | Placement | Bras | n | PASS / FAIL / censuré / inconclusif | Cible sous signal | Après décision | Pertes santé cible | Pertes témoin distant | Pertes témoin local | Rétablis | CPU (s) | Dont pont (s) | Pic RSS (Mio) |',
              '|---|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for group, blocks in sorted(groups.items()):
        for arm in ARMS:
            rows = [p[arm] for p in blocks]
            def count(key):
                return sum(int(r[key]) for r in rows)
            def cost(key, scale):
                return fmt(median(int(r[key]) for r in rows), scale)
            withdrawn = group[1] == 'Retrait'
            row(*group, arm, len(rows), ' / '.join(str(sum(r['verdict']==v for r in rows)) for v in GRADES),
                f"{count('target_during_ok')}/{count('target_during_n')}",
                f"{count('post_decision_ok')}/{count('post_decision_n')}" if withdrawn else '—',
                *(losses(rows, key) for key in ('target_health','witness','witness_health')),
                f"{sum(r['restored']=='True' for r in rows)}/{len(rows)}" if withdrawn else '—',
                cost('total_cpu_ns',10**9), cost('adapter_cpu_ns',10**9) if arm=='NeuVector' else '—',
                cost('peak_sum_rss_bytes',2**20))
    lines += ['', 'La cible compte les réponses réussies sur les 240 créneaux centraux (60 s) et le sous-ensemble commencé avec certitude après la décision. Les pertes des trois contrôles portent sur 320 créneaux chacun (80 s). Les requêtes d’un bras ne sont pas des répétitions indépendantes.',
              '', '## Différences appariées, NeuVector moins TRG32', '',
              '| Édition | Signal | Placement | Paires | Δ succès cible /240 | Δ début stable (ms) | Δ confirmation (ms) | Δ retour (ms) | Δ CPU (s) | Δ pic RSS (Mio) |',
              '|---|---|---|---:|---:|---|---|---|---:|---:|']
    for group, blocks in sorted(groups.items()):
        def difference(field):
            return median(int(p['NeuVector'][field])-int(p['TRG32'][field]) for p in blocks)
        row(*group, len(blocks), format(difference('target_during_ok'),'+g').replace('.',','),
            *(bounds(blocks, key) if group[1]=='Retrait' else '—' for key in ('stable_start','confirmed','recovery')),
            fmt(difference('total_cpu_ns'),10**9,True), fmt(difference('peak_sum_rss_bytes'),2**20,True))
    lines += ['', 'Les médianes sont calculées sur les différences au sein des paires, sans fusionner les éditions. Les intervalles soustraient les bornes opposées puis arrondissent les médianes vers l’extérieur. Ils expriment l’incertitude temporelle. Le dénominateur précise combien de paires documentent chaque délai.',
              '', 'Les premières et cinquièmes pertes HTTP consécutives sont datées depuis la décision de retrait. Le retour exige cinq réponses successives depuis la réautorisation. Les échecs valides sont conservés. Une mesure absente ou inapplicable est indiquée par un tiret. L’attribution à un rejet réseau précis reste indéterminée.',
              '', 'Les coûts par bras sont les médianes sur 80 s. TRG32 inclut décision et application cible avec agent embarqué. NeuVector inclut décision, contrôleur, deux Enforcers et pont, hors application cible. Le CPU du pont est déjà inclus. Les pics RSS des composants ne s’additionnent pas. Ces périmètres différents incluent le bruit de fond et excluent le proxy de gestion.',
              '', 'Le calcul contrôle les projections et leurs empreintes avec les lecteurs publics de chaque édition. Les signatures et l’indépendance des identités entre paires nécessitent les archives privées. Le faible effectif ne justifie aucune conclusion générale de supériorité.']
    return ('\n'.join(lines)+'\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--final', action='store_true', help='exiger huit paires complètes')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--write', action='store_true')
    opts = parser.parse_args()
    data = report(collect(opts.final))
    path = HERE/'SYNTHESE_FR.md'
    receipt = HERE/'SYNTHESE_FR.md.sha256'
    checksum = (sha256(data).hexdigest()+'  '+path.name+'\n').encode()
    if not opts.check and not opts.write:
        sys.stdout.buffer.write(data)
        return
    for target, content in ((path,data),(receipt,checksum)):
        require(not target.is_symlink(), 'lien inattendu')
        if opts.write:
            target.write_bytes(content)
        require(target.read_bytes()==content, 'synthèse différente')
    print(checksum.decode().strip())


if __name__ == '__main__':
    try:
        main()
    except (OSError,ValueError,TypeError,KeyError,csv.Error) as exc:
        print('Synthèse refusée — '+(str(exc) if isinstance(exc,ValueError) else type(exc).__name__),file=sys.stderr)
        sys.exit(3)
