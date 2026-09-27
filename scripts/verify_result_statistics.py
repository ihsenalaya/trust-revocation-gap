#!/usr/bin/env python3
"""Recompute archived experimental statistics without any manuscript dependency."""
import json
import math
import pathlib
import statistics
from datetime import datetime

from scipy.stats import mannwhitneyu
from phase7 import analyze_and_plot as historical
from summarize_trg_v4_final import build_summary, OUT_PATH

BASE = pathlib.Path(__file__).resolve().parent.parent


def load_rows(path):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if not rows or any(r.get('status') != 'ok' for r in rows):
        raise ValueError(f'{path}: missing data or unsuccessful trials')
    if len({r['run_id'] for r in rows}) != len(rows):
        raise ValueError(f'{path}: duplicate run_id')
    return rows


def cliffs_delta(a, b):
    return sum((x > y) - (x < y) for x in a for y in b) / (len(a) * len(b))


def validate():
    errors = []
    if json.loads(OUT_PATH.read_text()) != build_summary():
        errors.append('v4 derived summary differs from raw observations')
    stats = json.loads((BASE / 'results/phase7/statistical_analysis.json').read_text())
    _, rekor = historical.load_rekor_fulcio_raw()
    nvd, ghsa = historical.load_multisource_lag_raw()
    old = historical.load_enforcement()
    comparisons = [
        ('rekor_cert_to_log_vs_delta_rec_enf_revoked', rekor.tolist(), 'revoked'),
        ('nvd_minus_osv_vs_delta_rec_enf_critical_vuln', nvd.tolist(), 'critical_vuln'),
        ('ghsa_minus_osv_vs_delta_rec_enf_critical_vuln', ghsa.tolist(), 'critical_vuln'),
    ]
    for key, external, mode in comparisons:
        live = [r['delta_rec_plus_enf_s'] for r in old if r.get('status') == 'ok' and r.get('fault_mode') == mode and r.get('delta_rec_plus_enf_s') is not None]
        ratio = statistics.median(external) / statistics.median(live)
        expected = {'median_ratio_prop_over_rec_enf': ratio,
                    'orders_of_magnitude': math.log10(ratio),
                    'mannwhitney_p': float(mannwhitneyu(external, live, alternative='two-sided').pvalue),
                    'cliffs_delta': cliffs_delta(external, live)}
        stored = stats['H1_delta_pub_prop_vs_delta_rec_enf'][key]
        for field, value in expected.items():
            if not math.isclose(stored[field], value, rel_tol=1e-9, abs_tol=1e-15):
                errors.append(f'{key}/{field}: stored statistic differs from recomputation')
    parse = lambda value: datetime.fromisoformat(value.replace('Z', '+00:00'))
    for relative in ['results/phase10/e2e_trials_trg-v4-final.jsonl', 'results/enforcement/eviction_trials_trg-v4-final.jsonl']:
        for row in load_rows(BASE / relative):
            for field, start, end in [
                ('delta_t0_to_pub_s', 't0', 't_pub'),
                ('delta_pub_to_available_s', 't_pub', 't_available'),
                ('delta_available_to_observed_s', 't_available', 't_observed'),
                ('delta_observed_to_state_s', 't_observed', 't_state'),
                ('delta_state_to_effective_s', 't_state', 't_effective'),
                ('delta_t0_to_effective_s', 't0', 't_effective'),
            ]:
                value = (parse(row[end]) - parse(row[start])).total_seconds()
                if not math.isclose(row[field], value, rel_tol=0, abs_tol=1e-6):
                    errors.append(f'{row["run_id"]}/{field}: interval differs from timestamps')
    return errors


def main():
    try:
        errors = validate()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors = [str(exc)]
    if errors:
        print('FAIL: experimental statistics')
        for error in errors:
            print('  - ' + error)
        return 1
    print('PASS: v4 summary, recorded E1/E2 intervals and three historical evidence-plane comparisons match raw inputs.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
