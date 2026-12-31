"""Reproduce the integrated withdrawal comparison from complete public pairs."""
import csv
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'revoke33'))
import replay
import measure
import boundaries
from check_tcp import need, number

STEPS = ['journal', 'ata', 'decision', 'anchor', 'decision_again', 'anchor_again', 'journal_again']
ELF = 'abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c'
SERIAL = 'sha256:5651b80be3959a1648f1e88c8f03e110b53082477fbaed2ad401adc10cb82326'
METRICS = ('read_ms', 'pre_bracket_ms', 'bracket_ms', 'post_read_ms',
           'phase1_ms', 'phase2_ms', 'T1_ms', 'T2_hi_ms', 'T4_onset_ms',
           'T4_confirmation_ms', 'fast_stable_start_ms', 'fast_stable_confirm_ms',
           'post_T0_ok', 'post_T2_rx', 'fast_post_T2_rx', 'witness_ok', 'fast_witness_ok')


def ms(ns):
    return round(ns / 1e6, 6)


def plan(rows):
    by_run = {p['run']: p for p in rows}
    expected = {f'trg32-rx-{w}1{b}{i}a' for w in 'ab' for b in '12' for i in '12'}
    need(len(rows) == 8 and set(by_run) == expected, 'plan slots')
    for w in 'AB':
        arms = [p for p in rows if p['worker'] == w]
        need(len(arms) == 4 and len({p['block'] for p in arms}) == 2, 'worker plan')
        for b in {p['block'] for p in arms}:
            x, y = [p for p in arms if p['block'] == b]
            need(x['run'][:-2] == y['run'][:-2] and x['run'][-5].upper() == w and
                 x['run'][-2] == x['order'] == '1' and y['run'][-2] == y['order'] == '2'
                 and {x['variant'], y['variant']} == {'serial', 'parallel'}, 'pair order')
        need({p['variant'] for p in arms if p['order'] == '1'} == {'serial', 'parallel'}, 'balance')
    images = {v: {p['image'] for p in rows if p['variant'] == v} for v in ('serial', 'parallel')}
    need(images['serial'] == {SERIAL} and len(images['parallel']) == 1 and
         SERIAL not in images['parallel'] and re.fullmatch('sha256:[0-9a-f]{64}', next(iter(images['parallel']))),
         'image identities')
    return by_run


def slot(r, slots):
    run = r['run']
    original = r.get('retry_of') or run
    need(original in slots and (run == original and not r.get('retry_of') or
         run[:-1] == original[:-1] and re.fullmatch('[b-z]', run[-1:])), 'unplanned run or retry')
    p = slots[original]
    need(r['image'] == p['image'] and r['elf'] == ELF and r['phase_ms'] == 0 and
         r['lead_ms'] == 125 and r['family'] == 'integrated' and r['mode'] == 'watch', 'conditions')
    return p


def concurrency(intervals):
    # Half-open intervals. Keep the actual overlap and the elapsed span distinct.
    events = sorted((t, d) for lo, hi in intervals for t, d in ((lo, 1), (hi, -1)))
    active = peak = overlap = 0
    prev = events[0][0]
    for t, delta in events:
        if active > 1:
            overlap += t - prev
        active += delta
        peak = max(peak, active)
        prev = t
    return peak, ms(overlap)


def timing(r, variant):
    a, t0 = r['activation'], r['T0_ns']
    gets = a['gets']
    need([g['step'] for g in gets] == STEPS, 'GET order')
    intervals = [(g['before_ns'], g['after_ns']) for g in gets]
    for g, (lo, hi) in zip(gets, intervals):
        need(g['ok'] is True and number(lo) and number(hi) and
             a['begin'] <= lo < hi <= a['lo'], 'GET boundaries')
    first, last = intervals[0], intervals[-1]
    phase1, phase2 = intervals[1:4], intervals[4:6]
    lo1, hi1 = min(x for x, _ in phase1), max(y for _, y in phase1)
    lo2, hi2 = min(x for x, _ in phase2), max(y for _, y in phase2)
    need(first[1] <= lo1 and hi1 <= lo2 and hi2 <= last[0] <= a['t1'] <= last[1], 'GET barriers')
    if variant == 'serial':
        need(all(p[1] <= q[0] for p, q in zip(intervals, intervals[1:])), 'serial order')
    peak, overlap = concurrency(intervals)
    # T1 is captured inside the final HTTP read, before decoding completes.
    fields = dict(read_ms=ms(a['t1'] - a['begin']), pre_bracket_ms=ms(first[0] - a['begin']),
                  bracket_ms=ms(last[1] - first[0]), post_read_ms=ms(a['hi'] - a['t1']),
                  phase1_ms=ms(hi1 - lo1), phase2_ms=ms(hi2 - lo2), n_get=len(gets),
                  peak_get=peak, overlap_ms=overlap)
    rows = [dict(run=r['run'], variant=variant, step=g['step'], before_ms=ms(lo - t0),
                 after_ms=ms(hi - t0), duration_ms=ms(hi - lo),
                 other_overlapping=sum(x < hi and lo < y for x, y in intervals) - 1)
            for g, (lo, hi) in zip(gets, intervals)]
    return fields, rows


def pair(arms):
    need(len(arms) == 2 and [x['order'] for x in arms] == ['1', '2'], 'incomplete pair')
    variants = {x['variant']: x for x in arms}
    need(set(variants) == {'serial', 'parallel'}, 'variant mismatch')
    a, b = variants['serial'], variants['parallel']
    early = a['closed_early'] or b['closed_early']
    result = dict(worker=a['worker'], block=a['block'], first=arms[0]['variant'],
                  serial=a['run'], parallel=b['run'], serial_verdict=a['verdict'],
                  parallel_verdict=b['verdict'], closed_early=early)
    for k in METRICS:
        result['parallel_minus_serial_' + k] = (
            None if early or a[k] is None or b[k] is None else round(b[k] - a[k], 6))
    return result


def derive(data, slots):
    indexed = {slot(r, slots)['run']: r for r in data}
    need(len(data) > 0 and len(data) == len(indexed) == len({r['raw_sha256'] for r in data}),
         'empty, duplicate attempt or archive')
    runs, links, gets, groups = [], [], [], {}
    prior = {}
    for name, p in slots.items():
        if name not in indexed:
            continue
        r = indexed[name]
        need(r['reports_verified'] == 2 and r['final_channel'] == 'REVOKED/applied'
             and r['policy'] == 'ingress+egress' and r['activation']['state'] == 'REVOKED'
             and type(r['closed_early']) is bool and number(r['signal_ns'])
             and r['signal_ns'] <= r['T0_ns'], 'integrated withdrawal')
        links.append(replay.attachments(r))
        # Compare monotonic times only within each same-node, same-boot block.
        key = (p['worker'], p['block'])
        if key in prior:
            prev = prior[key]
            if not (prev.get('retry_of') or r.get('retry_of')):
                need(prev['links']['observer'][-1]['hi'] < r['links']['observer'][0]['lo'],
                     'overlapping or reversed arms')
        prior[key] = r
        row = measure.verify(r)
        fields, detail = timing(r, p['variant'])
        row.update(worker=p['worker'], block=p['block'], order=p['order'], variant=p['variant'],
                   retry_of=r.get('retry_of'), signal_to_decision_ms=ms(r['T0_ns'] - r['signal_ns']),
                   op_at_activation=r['activation']['op'], final_channel=r['final_channel'],
                   reports_verified=r['reports_verified'], closed_early=r['closed_early'],
                   image=r['image'], elf=r['elf'], **fields)
        runs.append(row)
        gets.extend(detail)
        groups.setdefault(key, []).append(row)
    pairs = [pair(arms) for arms in groups.values()]
    return {'integrated.csv': runs, 'paired.csv': pairs, 'detachment.csv': links,
            'gets.csv': gets, 'boundaries.csv': boundaries.verify(data, runs)}


def main(generate):
    with (HERE / 'order.csv').open(encoding='utf-8-sig', newline='') as stream:
        slots = plan(list(csv.DictReader(stream)))
    data = [replay.read(f) for f in sorted((HERE / 'proof').glob('*.json.gz'))]
    for name, rows in derive(data, slots).items():
        path = HERE / name
        raw = replay.table(rows).encode()
        if generate:
            path.write_bytes(raw)
        need(path.read_bytes() == raw, 'divergence ' + name)
        print(name, len(rows))


if __name__ == '__main__':
    need(sys.argv[1:] in ([], ['--generate']), 'usage: replay34.py [--generate]')
    main(bool(sys.argv[1:]))
