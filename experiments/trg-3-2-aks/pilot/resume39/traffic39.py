"""Two persistent sockets per client→target stream, no duplicated samples.

Inputs are the three complete role logs minus the separately checked signed
notification, the verified authority summary and the client notification time.
All times are on the same monotonic clock. No application execution is inferred.
"""
from pathlib import Path
import hashlib
import importlib.util

ROLES = ('client', 'target', 'witness')
FIELDS = ('revoke_ns', 'deny_hi_ns', 'grant_ns', 'allow_lo_ns', 'allow_hi_ns', 'run')
FLOWS = ('ct_keep', 'ct_fast')
PIN = '0c0237df94ce3aea212b089b2e2adbb0cfce628d4cf0cd5da36af8aaa0bcaeb1'


def need(ok, what):
    if not ok:
        raise ValueError(what)


def readers():
    # One private instance per replay. traffic_check pins and privately imports
    # both the revoke32 and revoke33 readers, with the 10 s regrant38 counts.
    src = Path(__file__).resolve().parents[1] / 'regrant38' / 'traffic_check.py'
    need(hashlib.sha256(src.read_bytes().replace(b'\r\n', b'\n')).hexdigest() == PIN, 'reader')
    spec = importlib.util.spec_from_file_location('r39_traffic', src)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def uint(x):
    return type(x) is int and x >= 0


def ms(t, origin):
    return None if t is None else round((t-origin)/1e6, 6)


def split(tcp, prior):
    need(type(tcp) is dict and set(tcp) == set(ROLES), 'roles')
    clean, traces, ports, frames = {}, {f: [] for f in FLOWS}, {}, {}
    for role in ROLES:
        rows = tcp[role]
        need(type(rows) is list and rows[0]['k']=='start' and rows[-1]['k']=='end', role)
        clean[role] = []
        for x in rows:
            if x.get('p') is not None:
                need(uint(x['p']) and 0 < x['p'] <= 65535, 'port')
                ports.setdefault(x['p'], len(ports)+1)
            k = x['k']
            if k == 'route39':
                need(role == 'client' and set(x) == {'k','f','i','v'} and x['f'] in FLOWS, 'route role')
                dest = traces[x['f']]
                n = prior.base.COUNT if x['f']=='ct_keep' else prior.fast.N
            elif k == 'fast39':
                lane, side = x['lane'], x['d']
                need(set(x) == prior.fast.FIELDS | {'lane'} and x['f']=='ct' and uint(lane)
                     and lane < 2 and (role, side) in (('client','tx'),('target','rx'))
                     and x['error'] is None, 'dual fast stream')
                at = rows[0]['at']
                need(uint(x['c']) and rows[0]['ns'] <= x['c'] < at and uint(x['end']) and
                     at + 10**10 + prior.fast.TAIL <= x['end'] <= rows[-1]['ns'], 'fast bounds')
                n = x['n']
                need(uint(n) and 0 < n <= prior.fast.N, 'fast count')
                meta = (x['p'],x['c'],x['end'],n)
                first, dest = frames.setdefault((lane,side), (meta,[]))
                need(meta == first, 'changed fast socket')
            else:
                need(not (k=='fast' and x['f']=='ct'), 'single-lane ct')
                clean[role].append(x)
                continue
            need(uint(x['i']) and x['i']==len(dest) and len(dest)%40==0 and type(x['v']) is list
                 and len(x['v'])==min(40,n-len(dest))>0, 'chunk order or size')
            dest.extend(x['v'])
    need([len(traces[f]) for f in FLOWS]==[prior.base.COUNT,prior.fast.N] and len(frames)==4
         and all(meta[3]==len(v) for meta,v in frames.values()), 'missing lane data')
    return clean, traces, ports, frames


def keep_rows(old, at, events):
    # base.read already verified endpoints, global schedule IDs and time bounds.
    # Check connection and response order separately for each physical stream.
    flow = 'ct_keep'
    streams = [(events['tx'][flow,i]['p'],events['tx'][flow,i]['c']) for i in range(2)]
    rows, accepted = [], {}
    for i in range(old.base.COUNT):
        x, y, late = (events[k].get((flow,i)) for k in ('tx','rx','late'))
        s,e,w,a,c,p,r = [x[k] for k in ('s','e','w','a','c','p','r')]
        due = at+i*old.base.STEP
        need(due<=s<due+old.base.STEP and s<=e and (not i or events['tx'][flow,i-1]['e']<=s),
             'ct_keep schedule')
        need((p,c) in streams and old.base.number(c) and (i>=2 or c>=s) and
             x['stage']=='response' and max(s,c)<=w<=a<=e, 'ct_keep write or socket')
        lane = streams.index((p,c))
        if y:
            need(y['p']==p and y['w']==w and old.base.number(y['c']) and
                 y['c']==accepted.setdefault(p,y['c']) and (i>=2 or y['c']>=s) and
                 max(w,y['c'])<=y['r']<=y['e'], 'ct_keep server')
        if late:
            need(r is None and late['p']==p and late['r']>=e, 'ct_keep late echo')
        elif r is not None:
            need(r<=e, 'ct_keep reply end')
        reply = late['r'] if late else r
        ok = x['status']=='ok'
        need(x['status'] in ('ok','timeout') and (ok or e>=s+old.SLA) and
             ok==(reply is not None and reply<s+old.SLA) and
             (reply is None or y and y['r']<=reply), 'ct_keep echo')
        rows.append(dict(i=i,lane=lane,s=s,w=w,a=a,rx=y['r'] if y else None,r=reply,
                         ok=ok,due=due,connected=None,timeout=not ok,missed=False,ambiguous=False))
    return rows, streams, accepted


def fast_rows(old, at, frames):
    rows, streams, accepted = {}, [], {}
    for lane in (0,1):
        (p,c,end,_),tx = frames[lane,'tx']
        (peer,arrival,stop,_),rx = frames[lane,'rx']
        need(peer==p and len(rx)<=len(tx), 'fast peer')
        streams.append((p,c))
        accepted[p] = arrival
        last, last_echo = -1, arrival
        for j, v in enumerate(tx):
            need(type(v) is list and len(v)==5 and all(uint(t) for t in v[:4]) and
                 (v[4] is None or uint(v[4])), 'fast tx schema')
            i = v[0]
            need(last<i<old.fast.N and i not in rows, 'fast global index')
            last = i
            due = at+i*old.fast.STEP
            s,w,a,r = (None if x is None else due+x for x in v[1:])
            need(s<=w<=a<=end and (r is None or w<=r<=end), 'fast send clock')
            received = None
            if j<len(rx):
                y = rx[j]
                need(type(y) is list and len(y)==4 and all(uint(t) for t in y) and
                     y[:2]==[i,v[2]] and y[1]<=y[2]<=y[3] and due+y[3]<=stop, 'fast echo order')
                received = due+y[2]
                need(last_echo<=received, 'fast receive order')
                last_echo = due+y[3]
            ok = r is not None and r<s+old.SLA
            rows[i]=dict(i=i,lane=lane,s=s,w=w,a=a,rx=received,r=r,ok=ok,due=due,connected=None,
                         timeout=not ok,missed=a>=due+old.fast.STEP,ambiguous=False)
    need(len(rows)==old.fast.N, 'missing fast operation')
    tx = [rows[i] for i in range(old.fast.N)]
    need(all(x['a']<=y['s'] for x,y in zip(tx,tx[1:])), 'fast scheduling order')
    return tx, streams, accepted


def route(flow, parsed, trace, aliases, hint, grant, enabled=None):
    rows, streams, accepted = parsed
    for lane, (p, c) in enumerate(streams):
        prev_rx, prev_reply = accepted.get(p), c
        for row in rows:
            if row['lane'] != lane:
                continue
            rx, r = row['rx'], row['r']
            need(rx is None or prev_rx is not None and prev_rx<=rx, 'non-prefix deliveries')
            need(r is None or rx is not None and prev_reply is not None and max(rx,prev_reply)<=r,
                 'non-prefix replies')
            prev_rx, prev_reply = rx, r

    switch = back = None
    primary = []
    for i,(x,v) in enumerate(zip(rows,trace)):
        need(type(v) is list and len(v)==10 and all(uint(t) for t in v[:4])
             and (all(uint(t) for t in v[4:]) if i else v[4:]==[None]*6), 'route schema')
        lane, offset, ready, remaining, q, unacked, notsent = v[:7]
        now = x['due']+offset
        need(lane==x['lane'] and x['s']<=now<=x['w'] and ready<=1 and
             (not ready or i>=2 and now>=hint) and (ready or switch is None) and
             (ready or enabled is None or x['s']<=enabled), 'route chronology')
        need(remaining==sum(r is None or r>now for r in primary), 'pending replies')
        if ready and switch is None:
            switch = i
        elif ready and back is None and remaining==q==unacked==notsent==0:
            back = i
        need(lane == (i if i<2 else int(ready and back is None)), 'wrong socket')
        if not lane:
            primary.append(x['r'])
    standby = [] if switch is None else rows[switch:back]
    returned = [] if back is None else rows[back:]
    switch_ns = rows[switch]['w'] if switch is not None else None
    back_ns = rows[back]['w'] if back is not None else None
    empty_ns = rows[back]['due']+trace[back][1] if back is not None else None
    d = dict(flow=flow, primary_port=aliases[streams[0][0]], standby_port=aliases[streams[1][0]],
             switch_i=switch, back_i=back, switch_ms=ms(switch_ns,grant), back_ms=ms(back_ns,grant),
             drain_ms=ms(empty_ns,switch_ns), queue_empty=back is not None,
             standby_n=len(standby), standby_ok=sum(x['ok'] for x in standby),
             post_return_n=len(returned), post_return_ok=sum(x['ok'] for x in returned),
             primary_recovered=any(x['ok'] for x in returned),
             first_primary_reply_ms=ms(next((x['r'] for x in returned if x['ok']),None),grant))
    for label,idx in [('switch',switch), ('back',back)]:
        for j,k in enumerate(('remaining','outq','unacked','notsent','retrans','backoff','rto_us'),3):
            d[label+'_'+k] = None if idx is None else trace[idx][j]
    return d


def _verify(tcp,auth,hint_ns):
    old = readers()
    clean,traces,ports,frames = split(tcp,old)
    pairs = old.fast.PAIRS
    old.fast.PAIRS = tuple(f for f in pairs if f!='ct')
    data = old.unpack(clean)
    old.fast.PAIRS = pairs
    trial,at,_,events = data
    need(trial==auth['run'] and at==auth['at_ns'] and uint(hint_ns) and
         auth['allow_hi_ns']<=hint_ns<=tcp['client'][-1]['ns'], 'hint or run')
    custom = dict(ct_keep=keep_rows(old,at,events), ct_fast=fast_rows(old,at,frames))
    need(len({p for _,streams,_ in custom.values() for p,c in streams})==4, 'reused ports')
    routes = [route(f,custom[f],traces[f],ports,hint_ns,auth['grant_ns'],auth.get('enabled_ns'))
              for f in FLOWS]

    # Reuse the pinned aggregation and verdict rules on the original timeline.
    # Only the dual streams require independent socket reconstruction.
    primary, auxiliary, counts = old.primary, old.auxiliary, old.flow_counts
    old.unpack = lambda _: data
    old.primary = lambda f,*a: custom[f][0] if f=='ct_keep' else primary(f,*a)
    old.auxiliary = lambda f,*a: custom['ct_fast'][0] if f=='ct' else auxiliary(f,*a)

    def merged(f,rows,*args):
        d = counts(f,rows,*args)
        if f in FLOWS:
            # Late replies may cross socket boundaries. Confirmation occurs
            # when all five replies have arrived, not at the last send index.
            for phase,t in [('post_grant',auth['grant_ns']),('post_allow',auth['allow_hi_ns'])]:
                subset = [x for x in rows if x['s']>t+old.EPS]
                for i in range(len(subset)-4):
                    streak = subset[i:i+5]
                    if all(x['ok'] for x in streak):
                        d[phase+'_stable_confirm_ms'] = ms(max(x['r'] for x in streak),t)
                        break
        return d

    old.flow_counts = merged
    out = old.verify(clean, **{k:auth[k] for k in FIELDS})
    out['routes'] = routes
    bad, unsure = out['failed'], out['uncertain']
    for d in routes:
        tag = d['flow']+':'
        out['summary'].update({d['flow']+'_'+k:v for k,v in d.items()
                              if k!='flow' and not k.endswith('_port')})
        if not d['standby_n']:
            unsure.append(tag+'handoff_missing')
        elif d['standby_ok']!=d['standby_n']:
            bad.append(tag+'handoff_interruption')
        if not d['queue_empty']:
            unsure.extend([tag+'drain_unobserved',tag+'primary_recovery_unobserved'])
        elif d['post_return_ok']!=d['post_return_n']:
            bad.append(tag+'primary_recovery_interruption')

    def grade(key):
        if any(key in s for s in bad):
            return 'FAIL'
        if any(key in s or s.endswith((':baseline',':schedule')) for s in unsure):
            return 'INCONCLUSIVE'
        return 'PASS'

    out['properties'] = {name:grade(key) for name,key in (
        ('deny','deny'), ('witness','witness'), ('after_grant','post_grant'),
        ('after_allow','post_allow'), ('handoff','handoff'), ('drain','drain'),
        ('primary_recovery','primary_recovery'))}
    out['anomalies'] = bad+unsure
    out['verdict'] = 'FAIL' if bad else 'INCONCLUSIVE' if unsure else 'PASS'
    return out


def verify(tcp,auth,hint_ns):
    """Raise ValueError for inconsistent traces. Retain all scientific failures."""
    try:
        return _verify(tcp,auth,hint_ns)
    except (KeyError,IndexError,TypeError,AttributeError) as e:
        raise ValueError('incomplete or malformed dual trace') from e
