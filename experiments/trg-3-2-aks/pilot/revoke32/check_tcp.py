"""Independent TCP-only replay on one boot. T2 is the map update's upper bound.

Times are absolute CLOCK_MONOTONIC ns. Packet attribution, identity, signature,
clock and same-boot checks on the controller and agent belong to the caller.
Invalid captures raise ValueError. A missing result is never a network denial.
"""
import json
from pathlib import Path

NS, EPS, STEP, TIMEOUT = 10**9, 5_000_000, 250_000_000, 180_000_000
COUNT, TAIL = 28, 600_000_000
FLOWS = tuple(p + '_' + m for p in ('ct','tw','cw','wc') for m in ('new','keep'))
TARGETS = FLOWS[:4]
FIELDS = {k:set(v.split()) | {'k'} for k,v in {
    'start':'role run at ns', 'end':'role ns errors', 'tx':'f i s e p c w a r stage status',
    'rx':'f i p c w r e', 'late':'f i p r'}.items()}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def number(n):
    return type(n) is int and n > 0


def unique(items):
    result = dict(items)
    need(len(result) == len(items), 'duplicate JSON key')
    return result


def read(path):
    events = {k:{} for k in ('tx','rx','late')}
    run = at = None
    for role in ('client','target','witness'):
        f = path / (role+'.log')
        need(f.is_file() and not f.is_symlink() and f.stat().st_size <= 140*1024,
             role+' missing, linked or oversized')
        rows = [json.loads(line, object_pairs_hook=unique) for line in f.read_bytes().splitlines()]
        need(len(rows) >= 2, role+' missing boundaries')
        for r in rows:
            need(type(r) is dict and type(r.get('k')) is str and
                 set(r) == FIELDS.get(r['k']), role+' schema')
        head, tail = rows[0], rows[-1]
        need(head['k']=='start' and tail['k']=='end' and head['role']==tail['role']==role and
             type(head['run']) is str and head['run'] and type(tail['errors']) is int and
             tail['errors']==0, role+' coverage or sensor errors')
        if run is None:
            run, at = head['run'], head['at']
        need(number(head['at']) and head['at']==at and head['run']==run and
             number(head['ns']) and number(tail['ns']) and head['ns']<at and
             tail['ns']>=at+COUNT*STEP+TAIL, role+' clock or plan')
        last = {}
        for row in rows[1:-1]:
            k = row['k']
            need(k in events and row['f'] in FLOWS and type(row['i']) is int and
                 0<=row['i']<COUNT, role+' flow/sequence')
            flow, i = row['f'], row['i']
            key = flow, i
            need(key not in events[k] and flow[int(k=='rx')]==role[0], role+' wrong endpoint or duplicate')
            if k=='tx':
                need(last.get(flow,-1)+1==i, flow+' tx order')
                last[flow]=i
            for field in ('s','e','c','w','a','r'):
                v = row.get(field)
                need(v is None or number(v) and at<=v<=tail['ns'], flow+' '+field+' timestamp')
            need(number(row['p']) and row['p']<=65535, flow+' port')
            events[k][key] = row
    need(len(events['tx'])==len(FLOWS)*COUNT, 'missing tx')
    return run, at, events


def reconstruct(flow, at, events):
    keep = flow.endswith('_keep')
    closed = False
    tx = []
    accepted = None
    for i in range(COUNT):
        key = flow, i
        x, y, late = (events[k].get(key) for k in ('tx','rx','late'))
        s,e,c,w,a,r = (x[k] for k in ('s','e','c','w','a','r'))
        stage,status = x['stage'], x['status']
        due = at+i*STEP
        tag = f'{flow}/{i}'
        need(number(s) and number(e) and due<=s<due+STEP and s<=e and
             (not tx or tx[-1]['e']<=s), tag+' schedule')
        need(stage in ('connect','send','response','closed') and
             status in ('ok','timeout','reset','refused','closed') and
             (stage=='closed')==(status=='closed')==closed,tag+' state')
        if keep and i:
            need((x['p'],c)==(tx[0]['p'],tx[0]['c']) and stage!='connect',tag+' reconnected')
        elif c is not None:
            need(s<=c<=e,tag+' connect time')
        if stage in ('connect','closed'):
            need(w is None and a is None and r is None and
                 (stage=='closed' or c is None),tag+' phantom write')
        else:
            need(number(c) and c<=e and (w is None or max(c,s)<=w<=e),tag+' write time')
            if stage=='send':
                need(a is None and r is None,tag+' send completion')
            else:
                need(number(w) and number(a) and w<=a<=e,tag+' missing send')
        if status=='timeout':
            need(e>=s+TIMEOUT,tag+' early timeout')
        if keep and not (status=='ok' or (status=='timeout' and stage=='response')):
            closed = True
        if y is not None:
            need(y['p']==x['p'] and y['w']==w and number(w) and number(y['r']) and
                 number(y['c']) and w<=y['r'] and y['c']<=y['r'] and
                 (y['e'] is None or y['r']<=y['e']),tag+' receive mismatch')
            if keep:
                if accepted is None:
                    accepted = y['c']
                need(y['c']==accepted,tag+' switched receiver stream')
            if not keep or not i:
                need(y['c']>=s,tag+' accept before connect')
        if late is not None:
            need(keep and stage=='response' and status=='timeout' and r is None and
                 late['p']==x['p'] and number(late['r']) and late['r']>=e,tag+' late reply')
        response = r if late is None else late['r']
        if response is not None:
            need(stage=='response' and y is not None and number(y['e']) and
                 max(y['r'],a)<=response and (late is not None or r<=e) and
                 status==('ok' if response<s+TIMEOUT else 'timeout'),tag+' unpaired reply')
        else:
            need(status!='ok',tag+' unverified success')
        # A persistent TCP write is not a receipt. A late server delivery,
        # missing attempt, reset or closed connection cannot prove blocking.
        x['rx'] = y is not None
        x['reply'] = response
        x['matched'] = (status=='timeout' and response is None and y is None and
                        ((not keep and stage=='connect') or
                         (keep and stage=='response' and a<s+TIMEOUT)))
        tx.append(x)
    return tx


def counts(rows,t0,t2):
    pre = [x for x in rows if x['e']<t0-EPS]
    decision = [x for x in rows if x['s']>t0+EPS]
    post = [x for x in rows if x['s']>t2+EPS]
    ok = [x for x in rows if x['status']=='ok']
    def successes(xs):
        return sum(x['status']=='ok' for x in xs)
    return dict(n=len(rows), ok=len(ok), pre_n=len(pre), pre_ok=successes(pre),
                post_T0_n=len(decision), post_T0_ok=successes(decision),
                post_T2_n=len(post), post_T2_ok=successes(post),
                post_T2_rx=sum(x['rx'] for x in post),
                post_T2_new_connected=sum(x['f'].endswith('_new') and x['c'] is not None for x in post),
                post_T2_sent=sum(x['a'] is not None for x in post),
                matched=sum(x['matched'] for x in post),
                closed=sum(x['stage']=='closed' for x in rows),
                late=sum(x['reply'] is not None and x['status']!='ok' for x in rows),
                overlap_T2=sum(abs(x['s']-t2)<=EPS for x in rows),
                boundary_rx=sum(abs(x['s']-t2)<=EPS and x['rx'] for x in rows),
                last_success_send_ns=max((x['w'] for x in ok), default=None),
                last_success_reply_ns=max((x['r'] for x in ok), default=None),
                last_reply_ns=max((x['reply'] for x in rows if x['reply'] is not None),default=None))


def times(rows,t2):
    post = [x for x in rows if x['s']>t2+EPS]
    t3 = next((x['e'] for x in post if x['matched']),None)
    t4 = confirm = None
    for j in range(len(post)-4):
        window = post[j:j+5]
        if all(x['matched'] for x in window) and window[-1]['e']-window[0]['s']>=NS:
            t4,confirm = window[0]['s'],window[-1]['e']
            break
    return dict(T3_ns=t3,T4_ns=t4,T4_confirm_ns=confirm)


def verify(path, t0, t2):
    run,at,events = read(Path(path))
    need(number(t0) and number(t2) and at<t0<=t2<at+COUNT*STEP,'transition outside traffic')
    streams = {f:reconstruct(f,at,events) for f in FLOWS}
    flows = {}
    failed, uncertain = [], []
    for f,rows in streams.items():
        d = counts(rows,t0,t2)
        d.update(times(rows,t2) if f in TARGETS else dict(T3_ns=None,T4_ns=None,T4_confirm_ns=None))
        flows[f] = d
        d['max_lag_ns'] = max(x['s']-at-x['i']*STEP for x in rows)
        if not d['pre_n'] or d['pre_ok']!=d['pre_n']:
            uncertain.append(f+':baseline')
        if f in TARGETS:
            if d['post_T2_rx'] or d['post_T2_new_connected']:
                failed.append(f+':post_activation_traffic')
            if d['T4_ns'] is None:
                uncertain.append(f+':no_stable_window')
            if d['matched']!=d['post_T2_n']:
                uncertain.append(f+':unmatched_after_activation')
        elif d['ok']!=d['n']:
            failed.append(f+':witness_interruption')
    def aggregate(group):
        return counts([x for f in group for x in streams[f]],t0,t2)
    def common(k):
        vals = [flows[f][k] for f in TARGETS]
        return max(vals) if None not in vals else None
    return dict(run=run,at_ns=at,T0_ns=t0,T2_ns=t2,
                T3_ns=min((flows[f]['T3_ns'] for f in TARGETS if flows[f]['T3_ns'] is not None),default=None),
                T4_ns=common('T4_ns'),T4_confirm_ns=common('T4_confirm_ns'),
                flows=flows,target=aggregate(TARGETS),witness=aggregate(FLOWS[4:]),
                anomalies=failed+uncertain,verdict='FAIL' if failed else 'INCONCLUSIVE' if uncertain else 'PASS')
