"""Paired integrated withdrawals. The signed guard and final activation stay distinct."""
import csv
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'revoke35'))
from replay35 import guard_fields as base_guard, guard_effects
from replay34 import ms, timing, concurrency, ELF, replay, measure, boundaries
from check_tcp import need, number

SERIAL = 'sha256:d7694ef7c31ab36d69f23206d0fdee8f4a727dd21ce012e18b35fd1cc5a12cb1'
METRICS = (
    'signal_to_decision_ms', 'read_start_ms', 'start_to_guard_ms', 'guard_hi_ms',
    'guard_to_final_ms', 'read_ms', 'T1_ms', 'T2_hi_ms', 'post_read_ms',
    'guard_first_timeout_ms', 'guard_stable_start_ms', 'guard_stable_confirm_ms',
    'guard_fast_first_missing_ms', 'guard_fast_stable_start_ms', 'guard_fast_stable_confirm_ms',
    'T4_onset_ms', 'T4_confirmation_ms', 'fast_stable_start_ms', 'fast_stable_confirm_ms',
    'post_T0_ok', 'fast_post_T0_ok', 'post_guard_rx', 'fast_post_guard_rx',
    'post_T2_rx', 'fast_post_T2_rx', 'witness_ok', 'fast_witness_ok')


def plan(rows):
    by_run = {p['run']: p for p in rows}
    expected = {f'trg32-rx-{w}{b}{i}a' for w in 'ab' for b in ('14', '15') for i in '12'}
    need(len(rows) == 8 and set(by_run) == expected, 'plan slots')
    for w in 'AB':
        arms = [p for p in rows if p['worker'] == w]
        need(len(arms) == 4, 'worker plan')
        for b in ('14', '15'):
            pair = [p for p in arms if p['block'] == b]
            need([x['order'] for x in pair] == ['1', '2'] and
                 all(x['run'] == f"trg32-rx-{w.lower()}{b}{x['order']}a" for x in pair)
                 and {x['variant'] for x in pair} == {'serial', 'concurrent'}, 'pair order')
        need({p['variant'] for p in arms if p['order'] == '1'} == {'serial', 'concurrent'}, 'balance')
    images = {p['image'] for p in rows if p['variant'] == 'concurrent'}
    need(all(p['image'] == SERIAL for p in rows if p['variant'] == 'serial') and
         len(images) == 1 and SERIAL not in images and re.fullmatch('sha256:[0-9a-f]{64}', next(iter(images))),
         'image identities')
    return by_run


def slot(r, slots):
    run = r['run']
    original = r.get('retry_of') or run
    need(original in slots and (run == original and r.get('retry_of') is None or
         run == original[:-1] + 'b' and r.get('retry_of') == original), 'unplanned run or retry')
    p = slots[original]
    need(r['image'] == p['image'] and r['elf'] == ELF and r['phase_ms'] == 0 and
         r['lead_ms'] == 125 and r['family'] == 'integrated' and r['mode'] == 'watch', 'conditions')
    return p


def guard_fields(r):
    # A rejected publication may force a new seven-read bracket. Preserve
    # every final timestamp. Only the guard gets its own earlier boundary.
    a, g = r['activation'], r['guard']
    first = a['gets'][0]
    signed = g.get('journal', first)
    need(signed['step'] == 'journal' and signed['ok'] is True and number(signed['before_ns'])
         and number(signed['after_ns']) and a['begin'] <= signed['before_ns'] < signed['after_ns']
         <= g['lo'] and signed['after_ns'] >= r['put_begin_ns'], 'guard journal timing')
    view = r
    if r['closed_early']:
        need('journal' in g and g['ns'] <= first['before_ns'] and
             g['record_sha256'] == a['record_sha256'], 'unproven guard before final retry')
        view = dict(r, activation=dict(a, gets=[signed] + a['gets']))
    else:
        need(signed == first, 'guard journal mismatch')
    fields = base_guard(view)
    fields.update(guard_journal_before_ms=ms(signed['before_ns'] - r['T0_ns']),
                  guard_journal_after_ms=ms(signed['after_ns'] - r['T0_ns']),
                  guard_to_retry_ms=ms(first['before_ns'] - g['hi']) if r['closed_early'] else None)
    return fields


def lookups(r, variant):
    a, g, t0 = r['activation'], r['guard'], r['T0_ns']
    fields = dict(start_to_guard_ms=ms(g['hi'] - a['begin']), lookup_peak=None,
                  lookup_overlap_ms=None, lookup_span_ms=None, last_lookup_to_guard_ms=None,
                  lookup_path='serial')
    need(variant in ('serial', 'concurrent'), 'arm')
    if variant == 'serial' or not a['hint']:
        # No watch wakeup means the normal serial path. Unmeasured concurrency
        # stays blank, including when both arms in a pair used that same path.
        need('lookups' not in g, 'unexpected owner timers')
        if variant == 'concurrent':
            fields['lookup_path'] = 'serial_fallback'
        return fields, []
    need('lookups' in g and 'journal' in g, 'signed owner and journal timers')
    first = g['journal']
    look = g['lookups']
    need([x['step'] for x in look] == ['pods', 'replicaset', 'deployment'],
         'lookup names')
    calls = look + [first]
    spans = [(x['before_ns'], x['after_ns']) for x in calls]
    for x, (lo, hi) in zip(calls, spans):
        need(x['ok'] is True and number(lo) and number(hi) and a['begin'] <= lo < hi <= g['lo'],
             'lookup coverage')
    peak, overlap = concurrency(spans)
    last = max(hi for _, hi in spans)
    fields.update(lookup_path='concurrent', lookup_peak=peak, lookup_overlap_ms=overlap,
                  lookup_span_ms=ms(last - min(lo for lo, _ in spans)),
                  last_lookup_to_guard_ms=ms(g['hi'] - last))
    rows = [dict(run=r['run'], step=x['step'], before_ms=ms(lo - t0), after_ms=ms(hi - t0),
                 duration_ms=ms(hi - lo), other_overlapping=sum(l < hi and lo < h for l, h in spans) - 1)
            for x, (lo, hi) in zip(calls, spans)]
    return fields, rows


def pair(arms):
    need(len(arms) == 2 and [x['order'] for x in arms] == ['1', '2'], 'incomplete pair')
    variants = {x['variant']: x for x in arms}
    need(set(variants) == {'serial', 'concurrent'}, 'variant mismatch')
    a, b = variants['serial'], variants['concurrent']
    early = a['closed_early'] or b['closed_early']
    result = dict(worker=a['worker'], block=a['block'], first=arms[0]['variant'],
                  serial=a['run'], concurrent=b['run'], serial_verdict=a['verdict'],
                  concurrent_verdict=b['verdict'], closed_early=early,
                  concurrent_path=b['lookup_path'])
    for k in METRICS:
        result['concurrent_minus_serial_' + k] = (
            None if early or a[k] is None or b[k] is None else round(b[k] - a[k], 6))
    return result


def derive(data, slots):
    indexed = {slot(r, slots)['run']: r for r in data}
    need(len(data) > 0 and len(data) == len(indexed) == len({r['raw_sha256'] for r in data}),
         'empty, duplicate attempt or archive')
    runs, links, gets, calls, flows, guards = [], [], [], [], [], []
    prior, groups = {}, {}
    for name, p in slots.items():
        if name not in indexed:
            continue
        r = indexed[name]
        need(r['reports_verified'] == 2 and r['final_channel'] == 'REVOKED/applied'
             and r['policy'] == 'ingress+egress' and r['activation']['state'] == 'REVOKED'
             and r['guard']['grant'] == r['guard']['pending'] == 0
             and type(r['closed_early']) is bool and number(r['signal_ns'])
             and r['signal_ns'] <= r['T0_ns'], 'integrated withdrawal')
        links.append(replay.attachments(r))
        key = (p['worker'], p['block'])
        if key in prior:
            prev = prior[key]
            if not (prev.get('retry_of') or r.get('retry_of')):
                need(prev['links']['observer'][-1]['hi'] < r['links']['observer'][0]['lo'],
                     'overlapping or reversed arms')
        prior[key] = r
        row = measure.verify(r)
        # Both arms already parallelize the two read waves after the first journal.
        fields, detail = timing(r, 'parallel')
        row.update(worker=p['worker'], block=p['block'], order=p['order'], variant=p['variant'],
                   retry_of=r.get('retry_of'), signal_to_decision_ms=ms(r['T0_ns'] - r['signal_ns']),
                   op_at_activation=r['activation']['op'], final_channel=r['final_channel'],
                   reports_verified=r['reports_verified'], closed_early=r['closed_early'],
                   image=r['image'], elf=r['elf'], **fields)
        row.update(guard_fields(r))
        extra, lookup_rows = lookups(r, p['variant'])
        row.update(extra)
        secondary, samples, limits = guard_effects(r)
        need(row['post_T0_ok'] == secondary['post_T0_ok'] and row['post_T0_n'] == secondary['post_T0_n'],
             'T0 denominators')
        row.update(secondary)
        flows.extend(samples)
        guards.extend(limits)
        calls.extend(lookup_rows)
        gets.extend(dict(x, variant=p['variant']) for x in detail)
        runs.append(row)
        groups.setdefault(key, []).append(row)
    pairs = [pair(arms) for arms in groups.values()]
    return {'integrated.csv': runs, 'paired.csv': pairs, 'gets.csv': gets, 'lookups.csv': calls,
            'detachment.csv': links, 'flows.csv': flows, 'boundaries.csv': boundaries.verify(data, runs),
            'guard_boundaries.csv': guards}


def main(generate):
    with (HERE / 'order.csv').open(encoding='utf-8-sig', newline='') as stream:
        slots = plan(list(csv.DictReader(stream)))
    data = [replay.read(f) for f in sorted((HERE / 'proof').glob('*.json.gz'))]
    for name, rows in derive(data, slots).items():
        path = HERE / name
        # An all-fallback release contains no concurrent lookup intervals.
        raw = replay.table(rows).encode() if rows else (
            b'run,step,before_ms,after_ms,duration_ms,other_overlapping\n')
        need(rows or name == 'lookups.csv', 'empty table')
        if generate:
            path.write_bytes(raw)
        need(path.read_bytes() == raw, 'divergence ' + name)
        print(name, len(rows))


if __name__ == '__main__':
    need(sys.argv[1:] in ([], ['--generate']), 'usage: replay36.py [--generate]')
    main(bool(sys.argv[1:]))
