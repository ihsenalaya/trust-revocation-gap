#!/usr/bin/env python3
"""Check the current manuscript's five numerical result tables and abstract.

RQ1 is recomputed from retrospective raw source records and the historical live
comparison. RQ2--RQ5 use trg-v4-final JSONL, not preliminary-campaign literals.
Checks are scoped to table cells; matching a number elsewhere cannot satisfy them.
Tolerances are half the last printed decimal place, including scientific notation.
"""
from __future__ import annotations

import json
import math
import pathlib
import re
import statistics as st
import sys
from datetime import datetime

from scipy.stats import mannwhitneyu

BASE = pathlib.Path(__file__).resolve().parent.parent
NUMBER = re.compile(r"(?<![A-Za-z0-9])[-+]?\d+(?:\.\d+)?(?:e[-+]?\d+)?", re.I)


def load_rows(path):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if not rows or any(r.get('status') != 'ok' for r in rows):
        raise ValueError(f'{path}: missing data or unsuccessful trials')
    if len({r['run_id'] for r in rows}) != len(rows):
        raise ValueError(f'{path}: duplicate run_id')
    return rows


def describe(values):
    values = list(values)
    if not values or not all(math.isfinite(v) for v in values):
        raise ValueError('missing or non-finite observations')
    q = st.quantiles(values, n=100, method='inclusive')
    return [st.median(values), q[24], q[74], st.mean(values), q[94]]


def delta(a, b):
    return sum((x > y) - (x < y) for x in a for y in b) / (len(a) * len(b))


def duration(row, end, start):
    parse = lambda s: datetime.fromisoformat(s.replace('Z', '+00:00'))
    return (parse(row[end]) - parse(row[start])).total_seconds()


def table_rows(tex, label):
    for match in re.finditer(r'\\begin\{table\*?\}.*?\\end\{table\*?\}', tex, re.S):
        block = match.group()
        if f'\\label{{{label}}}' in block:
            body = block.split('\\midrule', 1)[1].split('\\bottomrule', 1)[0]
            return [[c.strip() for c in line.strip().split('&')]
                    for line in body.split('\\\\') if '&' in line]
    raise ValueError(f'missing table {label}')


def numbers(text):
    text = re.sub(r'(\d+(?:\.\d+)?)\\times10\^\{(-?\d+)\}', r'\1e\2', text)
    return NUMBER.findall(text.replace('--', ' '))


def compare_values(label, printed, expected, failures):
    tokens = numbers(printed)
    if len(tokens) != len(expected):
        failures.append(f'{label}: expected {len(expected)} numeric cells, got {tokens}')
        return
    for token, value in zip(tokens, expected):
        mantissa, _, exponent = token.lower().partition('e')
        places = len(mantissa.split('.')[1]) if '.' in mantissa else 0
        tolerance = 0.5 * 10 ** (int(exponent or 0) - places)
        if not math.isfinite(value) or abs(float(token) - value) > tolerance + 1e-12:
            failures.append(f'{label}: printed {token}, recomputed {value:.12g}')


def validate(tex, base=BASE):
    failures = []
    paths = {
        'e1': 'results/phase10/e2e_trials_trg-v4-final.jsonl',
        'e2': 'results/enforcement/eviction_trials_trg-v4-final.jsonl',
        'e3': 'results/enforcement/quarantine_stable_trials_trg-v4-final.jsonl',
        'e4': 'results/scheduling/matched_budget_scheduler_trg-v4-final.jsonl',
        'e5': 'results/scalability/scalability_matrix_trg-v4-final.jsonl',
    }
    data = {k: load_rows(base / p) for k, p in paths.items()}
    for key, count in [('e1', 30), ('e2', 30), ('e3', 30), ('e4', 120), ('e5', 160)]:
        if len(data[key]) != count:
            failures.append(f'{key}: expected {count} trials, got {len(data[key])}')

    # Independently recompute retrospective H1 from the preserved raw records.
    from phase7 import analyze_and_plot as historical
    historical.RAW = base / 'data/raw'
    _, rekor = historical.load_rekor_fulcio_raw()
    nvd, ghsa = historical.load_multisource_lag_raw()
    historical_rows = [json.loads(l) for l in (base / 'results/enforcement/enforcement_trials.jsonl').read_text().splitlines() if l.strip()]
    h1_rows = table_rows(tex, 'tab:h1')
    if len(h1_rows) != 3:
        failures.append('tab:h1: expected three comparisons')
    for cells, ext, mode in zip(h1_rows, [rekor.tolist(), nvd.tolist(), ghsa.tolist()], ['revoked', 'critical_vuln', 'critical_vuln']):
        live = [r['delta_rec_plus_enf_s'] for r in historical_rows if r.get('status') == 'ok' and r.get('fault_mode') == mode and r.get('delta_rec_plus_enf_s') is not None]
        values = [math.log10(st.median(ext) / st.median(live)), float(mannwhitneyu(ext, live, alternative='two-sided').pvalue), delta(ext, live)]
        compare_values('tab:h1 ' + cells[0], ' '.join(cells[1:]), values, failures)

    e1 = data['e1']
    fields = ['delta_t0_to_pub_s', 'delta_pub_to_available_s', 'delta_available_to_observed_s', 'delta_state_to_effective_s', 'delta_t0_to_effective_s']
    rows = table_rows(tex, 'tab:e2e')
    if len(rows) != len(fields):
        failures.append('tab:e2e: expected five quantities')
    for cells, field in zip(rows, fields):
        compare_values('tab:e2e ' + field, ' '.join(cells[2:]), describe(r[field] for r in e1), failures)

    rows = table_rows(tex, 'tab:enforcement')
    if [r[0] for r in rows] != ['Eviction', 'Quarantine']:
        failures.append('tab:enforcement: missing/reordered modes')
    for cells, key in zip(rows, ['e2', 'e3']):
        trials = data[key]
        values = [r['delta_state_to_effective_s'] for r in trials] if key == 'e2' else [duration(r, 't_effective', 't_decision') for r in trials]
        med, low, high, _, p95 = describe(values)
        compare_values('tab:enforcement ' + key, ' '.join(cells[2:]), [len(trials), len(trials), med, low, high, p95], failures)

    rows = table_rows(tex, 'tab:scheduler')
    if len(rows) != 2:
        failures.append('tab:scheduler: expected two budgets')
    for cells, budget in zip(rows, [6.0, 12.0]):
        groups = [[r for r in data['e4'] if r['target_budget_calls_per_min'] == budget and r['strategy'] == s] for s in ['Adaptive', 'PeriodicUniform']]
        if any(len(g) != 30 for g in groups):
            raise ValueError(f'scheduler budget {budget}: incomplete cells')
        a, b = [[r['detection_latency_s'] for r in g] for g in groups]
        rate = st.median(r['actual_calls_per_min'] for r in groups[0])
        values = [rate, *describe(a)[:3], *describe(b)[:3], float(mannwhitneyu(a, b, alternative='two-sided').pvalue), delta(a, b)]
        compare_values('tab:scheduler budget ' + str(budget), ' '.join(cells), values, failures)

    rows = table_rows(tex, 'tab:scale')
    if len(rows) != 4:
        failures.append('tab:scale: expected four worker counts')
    for cells, workers in zip(rows, [1, 2, 4, 8]):
        group = [r for r in data['e5'] if r['worker_count'] == workers and r['resource_count'] == 80]
        if len(group) != 10:
            raise ValueError(f'scalability {workers}/80: expected 10 trials')
        values = [workers] + [st.median(r[f] for r in group) * scale for f, scale in [('T_total_s', 1000), ('T_queue_s', 1000), ('T_collector_s', 1000), ('cpu_m', 1), ('memory_Mi', 1)]]
        compare_values('tab:scale workers ' + str(workers), ' '.join(cells), values, failures)

    abstract = re.search(r'\\begin\{abstract\}(.*?)\\end\{abstract\}', tex, re.S)
    if not abstract:
        failures.append('missing abstract')
    else:
        ratio = st.median(r['delta_state_to_effective_s'] / r['delta_t0_to_effective_s'] for r in e1)
        compare_values('abstract', abstract.group(1), [len(e1), st.median(r['delta_t0_to_effective_s'] for r in e1), ratio * 100], failures)
    return failures


def main():
    try:
        failures = validate((BASE / 'paper/main.tex').read_text())
    except (ValueError, KeyError, OSError, IndexError) as exc:
        failures = [str(exc)]
    if failures:
        print('FAIL: current-manuscript verification:', file=sys.stderr)
        for failure in failures:
            print('  - ' + failure, file=sys.stderr)
        return 1
    print('PASS: five numerical result tables and abstract agree with raw observations at printed precision.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
