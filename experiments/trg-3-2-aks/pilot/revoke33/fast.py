"""Replay the auxiliary withdrawal channel only. Use unfiltered role logs.

All clocks are MONOTONIC ns, same boot. A row is relative to at + i * STEP.
tx = [attempt, send_start, send_complete, reply_or_null]
rx = [copied_send_start, receive, echo_sent]
A missing reply at 180 ms does not prove a packet drop. The stable auxiliary
signal requires five completed sends with neither delivery nor reply through
the end of observation. Only external kernel evidence can attribute a drop.
This channel does not replace the 250 ms measurements or their stable window.
"""
import json
from pathlib import Path

STEP, DEADLINE, N = 20_000_000, 180_000_000, 350
GUARD, TAIL = 5_000_000, 600_000_000
PAIRS = ('ct', 'tw', 'cw')
FIELDS = set('k f d i p c end error n v'.split())


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def unique(items):
    obj = dict(items)
    need(len(obj) == len(items), 'duplicate JSON key')
    return obj


def number(x):
    return type(x) is int and x >= 0


def load(path):
    frames, meta = {}, {}
    run = at = None
    for role in ('client', 'witness', 'target'):
        file = Path(path) / (role+'.log')
        need(file.is_file() and not file.is_symlink() and file.stat().st_size<=180*1024,
             role+' missing, linked or oversized')
        events = [json.loads(line, object_pairs_hook=unique) for line in file.read_bytes().splitlines()]
        need(len(events)>=2 and all(type(e) is dict for e in events), role+' incomplete log')
        first, last = events[0], events[-1]
        if run is None:
            run, at = first.get('run'), first.get('at')
        need(first.get('k')=='start' and last.get('k')=='end' and
             first.get('role')==last.get('role')==role and type(run) is str and run and
             first.get('run')==run and number(first.get('at')) and first['at']==at and
             number(first.get('ns')) and first['ns']<at and number(last.get('ns')) and
             last['ns']>=at+N*STEP+TAIL and number(last.get('errors')) and last['errors']==0,
             role+' plan, bounds or sensor errors')
        for x in events[1:-1]:
            if x.get('k') in ('tx','rx','late'):
                continue
            need(x.get('k')=='fast' and set(x)==FIELDS, role+' schema')
            f, d = x['f'], x['d']
            need(f in PAIRS and d in ('tx','rx') and f[int(d=='rx')]==role[0],
                 role+' unexpected stream')
            name = f+' '+d
            key = f, d
            need(x['error'] is None, name+' socket/reader error')
            need(number(x['c']) and first['ns']<=x['c']<at and number(x['p']) and 0<x['p']<=65535
                 and number(x['end']) and at+N*STEP+TAIL<=x['end']<=last['ns'],
                 name+' clock, port or session coverage')
            need(number(x['n']) and 0<x['n']<=N, name+' sample count')
            identity = (x['p'], x['c'], x['end'], x['n'])
            need(meta.setdefault(key,identity)==identity, name+' changed connection')
            arr = frames.setdefault(key, [])
            need(number(x['i']) and x['i']==len(arr) and x['i']%40==0 and
                 type(x['v']) is list and 0<len(x['v'])<=40 and len(arr)+len(x['v'])<=N,
                 name+' order, duplicate or invalid count')
            for row in x['v']:
                need(type(row) is list and len(row)==(4 if d=='tx' else 3) and
                     all(number(v) for v in row[:3]) and (d=='rx' or row[3] is None or number(row[3])),
                     name+' timestamps')
                due = at+len(arr)*STEP
                absolute = [due+v if v is not None else None for v in row]
                need(all(t is None or t<=x['end'] for t in absolute), name+' timestamp outside capture')
                arr.append(absolute)
    for f in PAIRS:
        need((f,'tx') in frames and (f,'rx') in frames and len(frames[f,'tx'])==N and
             all(meta[f,d][3]==len(frames[f,d]) for d in ('tx','rx')) and
             meta[f,'tx'][0]==meta[f,'rx'][0], f+' missing frames or socket mismatch')
    return run, at, frames


def replay(f, at, t0, t2, tx, rx):
    """TCP is ordered. The receiver checks the HMAC and contiguous index."""
    previous_send = previous_rx = previous_reply = at
    no_reply = False
    rows = []
    for i,(s,w,a,r) in enumerate(tx):
        due = at+i*STEP
        tag = f+' '+str(i)
        need(due<=s<=w<=a and previous_send<=s, tag+' send order')
        previous_send = a
        received = None
        if i<len(rx):
            source,received,echo = rx[i]
            need(w==source and w<=received<=echo and previous_rx<=received, tag+' receive order')
            previous_rx = echo
        if r is not None:
            need(not no_reply and received is not None and received<=r and previous_reply<=r,
                 tag+' unpaired or out-of-order reply')
            previous_reply = r
        else:
            no_reply = True
        ready = a<due+STEP
        answer = r is not None and r<s+DEADLINE
        rows.append(dict(s=s,w=w,a=a,rx=received,r=r,deadline=s+DEADLINE,
                         ready=ready,ok=answer,due=due,
                         absent=ready and received is None and r is None))
    pre = [x for x in rows if x['deadline']<t0-GUARD]
    post = [x for x in rows if x['s']>t2+GUARD]
    missing = [x for x in post if not x['ok']]
    stable = next((post[j:j+5] for j in range(len(post)-4)
                   if all(x['absent'] for x in post[j:j+5])), None)
    return dict(n=N, rx=len(rx), ok=sum(x['ok'] for x in rows),
                late=sum(not x['ok'] and x['r'] is not None for x in rows),
                schedule_misses=sum(not x['ready'] for x in rows),
                max_start_lag_ns=max(x['s']-x['due'] for x in rows),
                pre_n=len(pre), pre_ok=sum(x['ok'] for x in pre),
                post_T2_n=len(post), post_T2_ok=sum(x['ok'] for x in post),
                post_T2_rx=sum(x['rx'] is not None for x in post),
                post_T2_no_delivery=sum(x['absent'] for x in post),
                overlap_T2=sum(abs(x['s']-t2)<=GUARD for x in rows),
                last_reply_ns=max((x['r'] for x in rows if x['r'] is not None),default=None),
                last_delivery_ns=rx[-1][1] if rx else None,
                first_missing_send_ns=missing[0]['w'] if missing else None,
                first_missing_ns=missing[0]['deadline'] if missing else None,
                stable_start_ns=stable[0]['s'] if stable else None,
                stable_confirm_ns=stable[-1]['deadline'] if stable else None)


def verify(path, t0, t2):
    run, at, frames = load(path)
    need(number(t0) and number(t2) and at<t0<=t2<at+N*STEP, 'decision/activation outside traffic')
    flows, uncertain, failed = {}, [], []
    for f in PAIRS:
        d = replay(f, at, t0, t2, frames[f,'tx'], frames[f,'rx'])
        flows[f] = d
        if d['schedule_misses']:
            uncertain.append(f+':missed_send_slot')
        if not d['pre_n'] or d['pre_n']!=d['pre_ok']:
            uncertain.append(f+':baseline')
        if f=='cw':
            if d['ok']!=N:
                failed.append(f+':witness_interruption')
        else:
            if d['post_T2_rx']:
                failed.append(f+':post_activation_delivery')
            if d['stable_start_ns'] is None:
                uncertain.append(f+':no_stable_window')
            if d['post_T2_no_delivery']!=d['post_T2_n']:
                uncertain.append(f+':unmatched_after_activation')
    def aggregate(group):
        keys = ('n','rx','ok','late','pre_n','pre_ok','post_T2_n','post_T2_ok',
                'post_T2_rx','post_T2_no_delivery','schedule_misses')
        return {k:sum(flows[f][k] for f in group) for k in keys}
    def common(k):
        vals = [flows[f][k] for f in ('ct','tw')]
        return max(vals) if None not in vals else None
    return dict(run=run, at_ns=at, T0_ns=t0, T2_ns=t2, step_ns=STEP, deadline_ns=DEADLINE,
                first_missing_ns=min((flows[f]['first_missing_ns'] for f in ('ct','tw')
                                      if flows[f]['first_missing_ns'] is not None),default=None),
                stable_start_ns=common('stable_start_ns'), stable_confirm_ns=common('stable_confirm_ns'),
                flows=flows, target=aggregate(('ct','tw')), witness=aggregate(('cw',)),
                attribution='not_established_by_tcp', anomalies=failed+uncertain,
                verdict='FAIL' if failed else 'INCONCLUSIVE' if uncertain else 'PASS')
