"""Independent public replay. Absolute mono timestamps stay within one run.

Only accepts time-aligned, complete captures. Observed violations are returned,
not raised. Public input contains receipts for private identity and signature
checks; this module cannot authenticate the redacted material itself.
"""
from pathlib import Path
import json
import random
from statistics import median
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'revoke32')]
import check_tcp
from check_tcp import need
import fast

GOAL = 200_000_000
METRICS = (
    'put_ack_ms', 'read_start_ms', 'T1_ms', 'T2_hi_ms', 'first_ingress_drop_seen_ms',
    'first_egress_drop_seen_ms', 'T3_timeout_ms', 'T4_onset_ms', 'T4_confirmation_ms',
    'post_T0_ok', 'post_T2_rx', 'witness_ok', 'fast_first_missing_ms',
    'fast_stable_start_ms', 'fast_stable_confirm_ms', 'fast_post_T2_rx', 'fast_witness_ok')
DIRECTIONS = ('ingress', 'egress')
ROLES = ('client', 'target', 'witness')
PREFIX = 'watch_minus_periodic_'
RESAMPLES, SEED = 5000, 330129


def uint(value):
    return type(value) is int and value >= 0


def streams(proof):
    t, hi = proof['T0_ns'], proof['activation']['hi']
    data = proof['tcp']
    need(set(data)==set(ROLES), 'three roles required')
    results = []
    with tempfile.TemporaryDirectory() as folder:
        for reader in (check_tcp, fast):
            for role in ROLES:
                rows = data[role]
                need(type(rows) is list and all(type(x) is dict for x in rows), role+' array')
                body = ''.join(json.dumps(x,separators=(',',':'),allow_nan=False)+'\n'
                               for x in rows if reader is fast or x['k']!='fast')
                (Path(folder)/(role+'.log')).write_bytes(body.encode())
            results.append(reader.verify(Path(folder), t, hi))
    primary, auxiliary = results
    need(primary['run']==auxiliary['run']==proof['run'] and
         primary['at_ns']==auxiliary['at_ns'], 'mixed TCP plans')
    return primary, auxiliary


def chronology(r):
    a = r['activation']
    t, h, sent, ack = (r[k] for k in ('T0_ns','T0_hi_ns','put_begin_ns','put_ack_ns'))
    need(type(r['run']) is str and r['run'] and r['mode'] in ('watch','periodic') and
         uint(r['signatures_verified']) and r['signatures_verified']>=2 and
         uint(r['offset_range_ns']) and r['offset_range_ns']<=check_tcp.EPS, 'scope, receipt or clock')
    need(a['k']=='activation' and a['run']==r['run'] and uint(a['g']) and a['g']>=2 and
         a.get('state','REVOKED')=='REVOKED' and a.get('grant',0)==0, 'activation identity')
    need(all(uint(x) for x in [t,h,sent,ack,a['begin'],a['t1'],a['lo'],a['hi'],a['ns'],a['hint']])
         and 0<t<=h<=sent<=ack and sent<=a['t1']<=a['lo']<=a['hi']<=a['ns']
         and 0<a['begin']<=a['t1'], 'decision or map timestamps')
    # A poll can already be in progress when the decision is published.
    # A watch arm also has the scheduled poll. Keep a timer win as such.
    if a['hint']:
        need(r['mode']=='watch' and sent<=a['hint']<=a['begin'], 'wake timestamp')


def kernel(r, at):
    a, records = r['activation'], r['counts']
    need(type(records) is list and len(records)>=2 and records[-1]['k']=='end'
         and all(z['k']=='counts' for z in records[:-1]), 'counter boundaries')
    need(all(z['run']==r['run'] and uint(z['ns']) for z in records)
         and all(x['ns']<y['ns'] for x,y in zip(records,records[1:]))
         and a['ns']<=records[0]['ns'] and records[-1]['ns']>=at+7_800_000_000, 'counter coverage')
    need(all(uint(z['lo']) and a['lo']<=z['lo']<=z['ns'] for z in records[:-1]),
         'counter timestamps')
    snapshots = [a['before']] + [z['counts'] for z in records]
    need(all(type(v) is list and len(v)==2 for v in snapshots), 'counter directions')
    final = records[-1]
    need(uint(final['grant']) and uint(final['generation']), 'final map fields')
    failures, uncertain, details = [], [], {}
    if final['grant']!=0 or final['generation']!=a['g']:
        failures.append('final_map_changed')
    for i, direction in enumerate(DIRECTIONS):
        sequence = [v[i] for v in snapshots]
        before, first, last = sequence[0], sequence[1], sequence[-1]
        keys = ('Pass','Drops','Syn','Payload','Other')
        need(all(all(uint(x[k]) for k in keys) and
                 max(x['Syn'],x['Payload'],x['Other'])<=x['Drops'] for x in sequence),
             direction+' counter fields')
        need(all(x[k]<=y[k] for k in keys for x,y in zip(sequence,sequence[1:])),
             direction+' counter rollback')
        if not before['Pass'] or before['Drops']:
            uncertain.append(direction+':not_clean_before_activation')
        # before is *before* replace(). Packets may straddle that interval.
        # A first-snapshot increment is ambiguous. Later increments are not.
        if first['Pass']>before['Pass']:
            uncertain.append(direction+':pass_across_map_update')
        if last['Pass']>first['Pass']:
            failures.append(direction+':pass_after_map_update')
        if any(last[k]==before[k] for k in ('Drops','Payload','Syn')):
            uncertain.append(direction+':missing_kernel_corroboration')
        details[direction] = {
            'first':next((x['ns'] for x in records if x['counts'][i]['Drops']>before['Drops']),None),
            'drops':last['Drops']-before['Drops'], 'syn':last['Syn']-before['Syn'],
            'payload':last['Payload']-before['Payload'],
            'pass_boundary':first['Pass']-before['Pass'], 'pass_after':last['Pass']-first['Pass']}
    status = 'FAIL' if failures else 'INCONCLUSIVE' if uncertain else 'PASS'
    return details, status, failures+uncertain


def combine(*statuses):
    return 'FAIL' if 'FAIL' in statuses else 'INCONCLUSIVE' if 'INCONCLUSIVE' in statuses else 'PASS'


def verify(proof):
    """Return one flat run row. ValueError means invalid or incomplete raw evidence."""
    try:
        return _verify(proof)
    except (KeyError, TypeError, IndexError, AttributeError) as err:
        raise ValueError('incomplete proof: '+str(err)) from err


def _verify(r):
    chronology(r)
    p, aux = streams(r)
    a, t = r['activation'], r['T0_ns']
    drops, kstatus, kernel_notes = kernel(r,p['at_ns'])
    target, high = p['target'], aux['target']
    def dt(x):
        return None if x is None else round((x-t)/1e6,6)
    def goal(start, evidence):
        # Same endpoint as revoke32. The fifth timeout is a separate time.
        times = [start,a['hi']]+[drops[d]['first'] for d in DIRECTIONS]
        if evidence!='PASS' or kstatus!='PASS' or None in times:
            return 'INCONCLUSIVE'
        return 'PASS' if max(times)-t<GOAL else 'FAIL'
    row = dict(run=r['run'], mode=r['mode'], trigger='watch' if a['hint'] else 'poll',
               put_ack_ms=dt(r['put_ack_ns']),hint_ms=dt(a['hint'] or None),
               read_start_ms=dt(a['begin']),T1_ms=dt(a['t1']),T2_lo_ms=dt(a['lo']),T2_hi_ms=dt(a['hi']),
               T3_timeout_ms=dt(p['T3_ns']),T4_onset_ms=dt(p['T4_ns']),T4_confirmation_ms=dt(p['T4_confirm_ns']),
               last_target_reply_ms=dt(target['last_success_reply_ns']),
               witness_ok=p['witness']['ok'],witness_n=p['witness']['n'],
               tcp_evidence=p['verdict'], kernel_evidence=kstatus,
               delay_goal=goal(p['T4_ns'],p['verdict']),
               post_T2_overlap_n=target['overlap_T2'],post_T2_overlap_rx=target['boundary_rx'],
               fast_first_missing_ms=dt(aux['first_missing_ns']),
               fast_stable_start_ms=dt(aux['stable_start_ns']),fast_stable_confirm_ms=dt(aux['stable_confirm_ns']),
               fast_witness_ok=aux['witness']['ok'],fast_witness_n=aux['witness']['n'],
               fast_evidence=aux['verdict'],fast_delay_goal=goal(aux['stable_start_ns'],aux['verdict']),
               verdict=combine(p['verdict'],aux['verdict'],kstatus),
               anomalies='|'.join(kernel_notes+p['anomalies']+['fast:'+x for x in aux['anomalies']]))
    for d,values in drops.items():
        row['first_'+d+'_drop_seen_ms'] = dt(values['first'])
        row.update({d+'_'+k:v for k,v in values.items() if k!='first'})
    for k in ('n','ok','pre_ok','pre_n','post_T0_ok','post_T0_n','post_T2_ok','post_T2_rx',
              'post_T2_n','post_T2_sent','post_T2_new_connected','matched','late','closed'):
        row[k] = target[k]
    row.update({'fast_'+k:v for k,v in high.items()})
    row['fast_post_T2_overlap_n'] = sum(aux['flows'][f]['overlap_T2'] for f in ('ct','tw'))
    for f in ('ct','tw'):
        item = aux['flows'][f]
        row['fast_'+f+'_last_delivery_ms'] = dt(item['last_delivery_ns'])
        row['fast_'+f+'_last_reply_ms'] = dt(item['last_reply_ns'])
        row['fast_'+f+'_first_missing_ms'] = dt(item['first_missing_ns'])
    return row


def paired(rows):
    """Complete matched blocks only. Keep failures and unavailable endpoints."""
    groups, runs = {}, set()
    for r in rows:
        mode, worker, block = r['mode'],r['worker'],r['block']
        need(mode in ('periodic','watch') and type(worker) is str and worker and worker!='ALL'
             and type(block) is int and 1<=block<=10, 'arm, worker or block')
        arms = groups.setdefault((worker,block),{})
        need(mode not in arms and r['run'] not in runs, 'duplicate arm or run')
        runs.add(r['run'])
        arms[mode] = r
    results = []
    for (worker,block), arms in sorted(groups.items()):
        need(set(arms)=={'periodic','watch'},'incomplete pair')
        p,q = arms['periodic'],arms['watch']
        for field in ('family','image','elf','phase','lead','phase_ms','lead_ms'):
            need(p.get(field)==q.get(field), 'non-comparable '+field)
        item = dict(worker=worker, block=block, before=p['run'], after=q['run'],
                    periodic_verdict=p['verdict'], watch_verdict=q['verdict'])
        for key in METRICS:
            item[PREFIX+key] = round(q[key]-p[key],6) if None not in (p[key],q[key]) else None
        results.append(item)
    return results


def interval(groups):
    """Percentile CI on a median of within-block differences, stratified by worker."""
    rng = random.Random(SEED)
    values = []
    for _ in range(RESAMPLES):
        sample = []
        for g in groups:
            sample.extend(rng.choices(g,k=len(g)))
        values.append(median(sample))
    values.sort()
    def quantile(p):
        loc = p*(len(values)-1)
        j = int(loc)
        return values[j]+(values[j+1]-values[j])*(loc-j)
    return round(quantile(.025),6),round(quantile(.975),6)


def summary(pairs):
    """One row per worker/metric and a stratified total. Missing is not zero."""
    blocks = {}
    for pair in pairs:
        worker, block = pair['worker'],pair['block']
        group = blocks.setdefault(worker,{})
        need(worker!='ALL' and type(block) is int and 1<=block<=10 and block not in group,
             'unknown or duplicate matched block')
        group[block] = pair
    if not blocks:
        return []
    need(len(blocks)<=2,'two workers expected')
    output = []
    for worker in sorted(blocks)+['ALL']:
        names = sorted(blocks) if worker=='ALL' else [worker]
        planned = 20 if worker=='ALL' else 10
        for metric in METRICS:
            groups = []
            for name in names:
                values = [v[PREFIX+metric] for _,v in sorted(blocks[name].items())]
                groups.append([v for v in values if v is not None])
            sample = [v for g in groups for v in g]
            lo,hi = interval(groups) if len(sample)==planned else (None,None)
            output.append(dict(worker=worker, metric=metric, n_planned=planned, n_pairs=len(sample),
                               median=round(median(sample),6) if sample else None,
                               ci95_lo=lo, ci95_hi=hi))
    return output
