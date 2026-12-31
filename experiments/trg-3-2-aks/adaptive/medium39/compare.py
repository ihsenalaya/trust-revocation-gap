"""Recheck exported H summaries against pinned HG, E, F and G summaries.

Costs and archive identities appear once per arm, on High. GET/min is the
observed 72 s average. Sliding peaks are separate private-replay aggregates.
Public summaries allow recomputation of detection bounds, not reverification
of the private signatures, full acquisition times or two remote copies.
"""
import argparse
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'hg07'
PINS = {
    'h07': ('p5v3-120-27', 'f1d0856c19450ffc59b2d2105ef44cca75065968914c4ad0d780888f36d321c7'),
    'h09': ('p5v3-120-14', '3d3751cb1b04eb3a0727e8e60b228b64a31f51289e85d6d452aa5fcacb445895'),
}
REVISION = '467e56ac70f1a90a61a3ea665ad12de6b9415d7f'
IMAGE = 'sha256:66b63444133d92dca2c4a071ea944da3fc36554e4d59c20f26f7a83a29543ebb'
BINARY = 'd0853fdf6a5360570ce169e0afabe80d61ce7fa75a6f931116ec11205eadc621'


def need(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes().replace(b'\r\n', b'\n')
    need(not path.is_symlink() and hashlib.sha256(data).hexdigest() == expected, str(path))
    return data


pinned(PARENT/'report.py', 'a1ff54a42a85871d39743d6debf94d554a2222c220f181567c7b549c54a40233')
sys.path.insert(0, str(PARENT))
import report
SLOTS = {f'{p.lower()}-{i}': p for p in report.LEVELS for i in range(1, 5)}


def unique(items):
    result = dict(items)
    need(len(result) == len(items), 'duplicate JSON key')
    return result


def controls(block):
    data = pinned(report.RESULTS/'hg07'/(block+'.csv'), PINS[block][1])
    rows = list(csv.DictReader(io.StringIO(data.decode())))
    need([(r['block'], r['priority'], r['version']) for r in rows] ==
         [(block, p, v) for p in report.LEVELS for v in ('HG','E','F','G')], 'controls')
    return rows


def audit_arm(a, medium_ms):
    report.audit(a, SLOTS)
    need(set(a['classes']) == set(report.LEVELS) and
         a['detections'] == sum(c['detected'] for c in a['classes'].values()) and
         a['censored'] == 12-a['detections'], 'event totals')
    for level, period in zip(report.LEVELS, (5000, medium_ms, 8610)):
        t = a['multi']['timing']['classes'][level]
        n = t['n']
        need(0 <= t['over_tau'] <= n and n > 0 and
             (t['gap_ns']['max'] > 9*report.S) == (t['over_tau'] > 0), 'freshness')
        # An interval with missing endpoints cannot substantiate the period.
        if all(t[k] == n for k in ('matched','expected_anchor','one_read','due_reused')):
            need(t['gap_ns']['sum'] == period*10**6*n + t['wait_ns']['sum'] +
                 t['residual_ns']['sum'], level+' cadence')
    cost, o = a['costs']['nominal'], a['overhead']
    g = cost['gets']
    need(g == o['source_get'] and math.isclose(cost['get_cpm'], g*60/72) and
         0 < o['peak_get_60s'] <= min(g, o['trace_peak_60s']) and
         max(g, o['trace_peak_60s']) <= o['trace_peak_72s'] <= o['trace_get'] == a['reads'],
         'GET counts')
    for width, observed, cap in ((60, o['peak_get_60s'], 120), (72, g, 144)):
        need(o[f'within_{width}s_budget'] is (observed <= cap) and
             o[f'trace_within_{width}s_budget'] is (o[f'trace_peak_{width}s'] <= cap),
             'inconsistent budget flag')
    need(o['kubernetes_total'] >= o['kubernetes_get'] >= 0 and
         o['kubernetes_error'] == o['kubernetes_expected_fault_selector_404'] +
         o['kubernetes_other_errors'] and o['rss_end_bytes'] > 0 and
         0 <= o['cpu_s'] < math.inf, 'costs')


def checked(block, doc, seen):
    a, = doc['arms']
    need(doc['block'] == block and doc['source_pair'] == PINS[block][0] and
         doc['budget'] == 120 and doc['delay_ns'] == 0 and doc['seconds'] == 72 and
         doc['pre_count'] == 481 and 0 <= doc['clock_span_ns'] <= 5_000_000 and
         doc['copies'] == 2 and doc['main_series'] is False and
         doc['contract'] == 'adaptive32h-hg-v1' and doc['revision'] == REVISION and
         doc['operator_image'] == IMAGE and a['operator_sha256'] == BINARY and
         re.fullmatch('a32h-'+block+'-(?!00)[0-9]{2}', doc['run']) and
         a['uid'] == doc['run']+'-a88h' and a['arm'] == 'A88H', 'H protocol or source')
    for pin in (a['archive_sha256'], a['result_sha256'], doc['opening_sha256'],
                doc['result_sha256'], doc['spec_sha256']):
        need(re.fullmatch('[0-9a-f]{64}',pin) and pin not in seen, 'invalid or repeated receipt')
        seen.add(pin)
    audit_arm(a, 6025)
    return a


def compare(block, doc, seen):
    ref = controls(block)
    seen.update(r[k] for r in ref for k in ('archive_sha256','result_sha256') if r[k])
    a = checked(block, doc, seen)
    for level in report.LEVELS:
        c = a['classes'][level]
        lo, hi = c['mean_restricted_30s_ns']
        h = dict(block=block, priority=level, version='H', withdrawals=4,
                 rmst30_lo_ns=lo, rmst30_hi_ns=hi, direction='')
        for k in ('detected','censored','tau_s','over_tau','gaps','right_missing','max_gap_ns','gets'):
            h[k] = c[k]
        for t in ('5','10'):
            for k in ('by','later','unknown'):
                h[k+t] = c['horizons'][t][k]
        if level == 'High':
            h.update(source_total=a['overhead']['source_get'], signatures=a['signatures'],
                     archive_sha256=a['archive_sha256'], result_sha256=doc['result_sha256'])
            for k in ('peak_get_60s','trace_peak_60s','trace_peak_72s','trace_within_60s_budget',
                      'trace_within_72s_budget','kubernetes_get','kubernetes_total',
                      'kubernetes_other_errors','cpu_s','rss_end_bytes'):
                h[k] = a['overhead'][k]
        for d in [r for r in ref if r['priority']==level]+[h]:
            need(int(d['withdrawals']) == int(d['detected'])+int(d['censored']) == 4 and
                 int(d['tau_s']) == 9, 'population')
            # Only compare arms with the same stimulus and the same class.
            for k in ('g_minus_arm_lo_ns','g_minus_arm_hi_ns'):
                d.pop(k, None)
            if d['version']!='H':
                left, right = lo-float(d['rmst30_hi_ns']), hi-float(d['rmst30_lo_ns'])
                d.update(h_minus_arm_lo_ns=left, h_minus_arm_hi_ns=right,
                         direction='faster' if right<0 else 'slower' if left>0 else 'uncertain')
            d.update(stimulus=doc['source_pair'], budget=120, seconds=72,
                     class_get_per_min=round(int(d['gets'])*60/72, 6),
                     source_get_per_min=round(int(d['source_total'])*60/72, 6) if level=='High' else '')
            yield d


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--block', choices=PINS)
    parser.add_argument('--generate', action='store_true')
    args = parser.parse_args()
    seen = set()
    for block in ([args.block] if args.block else PINS):
        src = HERE/'proof'/(block+'.json')
        need(src.resolve().parent == HERE/'proof' and not src.is_symlink(), 'unsafe input')
        doc = json.loads(src.read_bytes(), object_pairs_hook=unique)
        rows = list(compare(block, doc, seen))
        text = io.StringIO()
        out = csv.DictWriter(text, fieldnames=rows[0], lineterminator='\n')
        out.writeheader()
        out.writerows(rows)
        data = text.getvalue().encode()
        dst = HERE/(block+'.csv')
        need(not dst.is_symlink(), 'unsafe CSV')
        if args.generate and not dst.exists():
            with dst.open('xb') as f:
                f.write(data)
        need(dst.read_bytes() == data, 'comparison mismatch '+block)
        print(dst.name, len(rows), 'rows', hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
