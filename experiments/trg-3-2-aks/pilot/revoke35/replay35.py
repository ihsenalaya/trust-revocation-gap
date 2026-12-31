"""Separate early denial effects from final signed activation on the same TCP traces."""
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'revoke34'))
from replay34 import ms, timing, ELF, replay, measure, boundaries
import check_tcp
import fast
from check_tcp import need, number

RUNS = ['trg32-rx-a131a', 'trg32-rx-b131a']


def guard_fields(r):
    a, g, t0 = r['activation'], r['guard'], r['T0_ns']
    gets = a['gets']
    need(g['run'] == a['run'] == r['run'] and g['signed_verified'] is True
         and number(g['g']) and number(g['old_g']) and g['g'] == g['old_g'] + 1 == a['g']
         and g['record_sha256'] == a['record_sha256'] and re.fullmatch('[a-f0-9]{64}', g['record_sha256']),
         'guard identity or signature receipt')
    need(all(number(g[k]) for k in ('lo', 'hi', 'ns')) and r['put_begin_ns'] <= gets[0]['after_ns']
         <= g['lo'] <= g['hi'] <= g['ns'] <= min(x['before_ns'] for x in gets[1:4]),
         'guard outside authenticated journal and first read wave')
    out = dict(guard_lo_ms=ms(g['lo'] - t0), guard_hi_ms=ms(g['hi'] - t0),
               guard_to_final_ms=ms(a['hi'] - g['hi']),
               journal_end_to_guard_ms=ms(g['hi'] - gets[0]['after_ns']),
               guard_generation=g['g'], guard_old_generation=g['old_g'],
               guard_signed_verified=g['signed_verified'])
    stamps = [g['before'], g['after'], a['before'], r['counts'][-1]['counts']]
    need(all(type(v) is list and len(v) == 2 for v in stamps), 'guard hooks')
    for i, direction in enumerate(measure.DIRECTIONS):
        base, after, final, end = [v[i] for v in stamps]
        for k in ('Pass', 'Drops', 'Syn', 'Payload', 'Other'):
            values = [v[i][k] for v in stamps]
            need(all(measure.uint(n) for n in values) and sorted(values) == values,
                 'guard counter rollback')
        for v in stamps:
            need(max(v[i][k] for k in ('Syn', 'Payload', 'Other')) <= v[i]['Drops'],
                 'guard drop counters')
        prefix = 'guard_' + direction + '_'
        out[prefix + 'pass_across'] = after['Pass'] - base['Pass']
        out[prefix + 'pass_after'] = end['Pass'] - after['Pass']
        out[prefix + 'drops_across'] = after['Drops'] - base['Drops']
        out[prefix + 'drops_until_final'] = final['Drops'] - after['Drops']
    return out


def flow_counts(r):
    """Check all eleven streams independently, including sends inside the 5 ms margin."""
    rows = [e for events in r['tcp'].values() for e in events]
    start = next(e['at'] for e in rows if e['k'] == 'start')
    out = []
    for f in (*check_tcp.FLOWS, *fast.PAIRS):
        events = [e for e in rows if e.get('f') == f]
        aux = f in fast.PAIRS
        if aux:
            parts = sorted((e for e in events if e['d'] == 'tx'), key=lambda e: e['i'])
            tx = [v for part in parts for v in part['v']]
            received = sum(len(e['v']) for e in events if e['d'] == 'rx')
            samples = [(start + i * fast.STEP + s, i < received, rep is not None and rep - s < fast.DEADLINE)
                       for i, (s, _, _, rep) in enumerate(tx)]
        else:
            rx = {e['i'] for e in events if e['k'] == 'rx'}
            samples = [(e['s'], e['i'] in rx, e['status'] == 'ok') for e in events if e['k'] == 'tx']
        need(len(samples) == (fast.N if aux else check_tcp.COUNT), 'flow size')
        item = dict(run=r['run'], flow=f, auxiliary=aux, target=f in (*check_tcp.TARGETS, 'ct', 'tw'),
                    n=len(samples))
        for key, t in [('T0', r['T0_ns']), ('guard', r['guard']['hi']), ('T2', r['activation']['hi'])]:
            for suffix, margin in [('_strict', 0), ('', check_tcp.EPS)]:
                post = [(rx, ok) for s, rx, ok in samples if s > t + margin]
                item[key + suffix + '_n'] = len(post)
                item[key + suffix + '_rx'] = sum(rx for rx, _ in post)
                item[key + suffix + '_ok'] = sum(ok for _, ok in post)
        out.append(item)
    return out


def guard_effects(r):
    # The existing TCP readers accept a cut time. Use the actual upper bound
    # of the guard here only, preserving every field of the original proof.
    view = dict(r, activation=r['guard'])
    primary, aux = measure.streams(view)
    dt = lambda t: None if t is None else ms(t - r['T0_ns'])
    out = dict(guard_tcp_evidence=primary['verdict'], guard_fast_evidence=aux['verdict'],
               guard_first_timeout_ms=dt(primary['T3_ns']), guard_stable_start_ms=dt(primary['T4_ns']),
               guard_stable_confirm_ms=dt(primary['T4_confirm_ns']),
               guard_fast_first_missing_ms=dt(aux['first_missing_ns']),
               guard_fast_stable_start_ms=dt(aux['stable_start_ns']),
               guard_fast_stable_confirm_ms=dt(aux['stable_confirm_ns']),
               guard_anomalies='|'.join(primary['anomalies'] + ['fast:' + s for s in aux['anomalies']]))
    flows = flow_counts(r)
    for prefix, result in [('', primary), ('fast_', aux)]:
        for is_target, group in [(True, 'target'), (False, 'witness')]:
            subset = [v for v in flows if v['auxiliary'] == bool(prefix) and v['target'] == is_target]
            for k in ('n', 'rx', 'ok'):
                need(sum(v['guard_' + k] for v in subset) == result[group]['post_T2_' + k],
                     'guard totals')
        for k in ('T0', 'T0_strict', 'guard', 'guard_strict', 'T2_strict'):
            for metric in ('n', 'rx', 'ok'):
                key = k + '_' + metric
                out[prefix + 'post_' + key] = sum(v[key] for v in flows
                                                  if v['auxiliary'] == bool(prefix) and v['target'])
    out.update(post_guard_sent=primary['target']['post_T2_sent'],
               post_guard_new_connected=primary['target']['post_T2_new_connected'],
               post_guard_matched=primary['target']['matched'],
               fast_post_guard_no_delivery=aux['target']['post_T2_no_delivery'])
    guard_rows = [{k.replace('T2', 'guard'): v for k, v in row.items()} for row in boundaries.boundary(view)]
    for item in guard_rows:
        ref = next(x for x in flows if x['flow'] == item['flow'])
        need(all(ref[k] == item[k] for k in ref if k in item), 'guard flow mismatch')
    return out, flows, guard_rows


def derive(data, image):
    need(re.fullmatch('sha256:[0-9a-f]{64}', image) and sorted(r['run'] for r in data) == RUNS
         and len({r['raw_sha256'] for r in data}) == 2, 'two distinct runs and pinned image')
    runs, links, gets, flows, guards = [], [], [], [], []
    for r in data:
        need(r['image'] == image and r['elf'] == ELF and r['mode'] == 'watch' and r['family'] == 'integrated'
             and r['phase_ms'] == 0 and r['lead_ms'] == 125 and r['reports_verified'] == 2
             and r['final_channel'] == 'REVOKED/applied' and r['policy'] == 'ingress+egress'
             and r['activation']['state'] == 'REVOKED' and type(r['closed_early']) is bool
             and number(r['signal_ns']) and r['signal_ns'] <= r['T0_ns'], 'integrated conditions')
        links.append(replay.attachments(r))
        row = measure.verify(r)
        fields, detail = timing(r, 'parallel')
        row.update(worker=links[-1]['worker'], signal_to_decision_ms=ms(r['T0_ns'] - r['signal_ns']),
                   op_at_activation=r['activation']['op'], final_channel=r['final_channel'],
                   reports_verified=r['reports_verified'], closed_early=r['closed_early'],
                   image=r['image'], elf=r['elf'], **fields)
        row.update(guard_fields(r))
        secondary, samples, limits = guard_effects(r)
        need(row['post_T0_ok'] == secondary['post_T0_ok'] and row['post_T0_n'] == secondary['post_T0_n'],
             'T0 denominators')
        row.update(secondary)
        flows.extend(samples)
        guards.extend(limits)
        gets.extend(detail)
        runs.append(row)
    return {'integrated.csv': runs, 'gets.csv': gets, 'detachment.csv': links, 'flows.csv': flows,
            'boundaries.csv': boundaries.verify(data, runs), 'guard_boundaries.csv': guards}


def main(generate):
    data = [replay.read(f) for f in sorted((HERE / 'proof').glob('*.json.gz'))]
    image = (HERE / 'image.txt').read_text(encoding='ascii').strip()
    for name, rows in derive(data, image).items():
        path = HERE / name
        raw = replay.table(rows).encode()
        if generate:
            path.write_bytes(raw)
        need(path.read_bytes() == raw, 'divergence ' + name)
        print(name, len(rows))


if __name__ == '__main__':
    need(sys.argv[1:] in ([], ['--generate']), 'usage: replay35.py [--generate]')
    main(bool(sys.argv[1:]))
