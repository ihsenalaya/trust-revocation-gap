"""TCP-only replay on one boot. Server receipts are not application execution.

Preconditions checked by the caller: signed decisions, verified map bounds,
identity and shared CLOCK_MONOTONIC. Without the release interval, the old
withdrawal-only readers would treat every successful recovery as a leak.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EPS, SLA = 5_000_000, 180_000_000
ROLES = ('client', 'target', 'witness')


def need(ok, what):
    if not ok:
        raise ValueError(what)


def reader(file, sha):
    # Private module instances keep the historical reader configuration intact.
    path = ROOT / file
    need(hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest() == sha, file)
    spec = importlib.util.spec_from_file_location('rg38_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = reader('revoke32/check_tcp.py', '3d7fbccf9713fde9e2240d076d3298eaedff040662cb794038ce17752ca50d90')
fast = reader('revoke33/fast.py', 'fba74eb0e2642a531633c251306c84ec48589549e8f3c3e1a0ad3506555eda4e')
base.COUNT, fast.N = 40, 500
need(base.STEP * base.COUNT == fast.STEP * fast.N == 10**10 and
     base.TIMEOUT == fast.DEADLINE == SLA and base.EPS == fast.GUARD == EPS, 'timing')


def unpack(tcp):
    need(type(tcp) is dict and set(tcp) == set(ROLES), 'three roles')
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        for role, records in tcp.items():
            need(type(records) is list and all(type(r) is dict and 'k' in r for r in records), role)
            (path / (role+'.log')).write_bytes(b''.join(
                json.dumps(x, separators=(',', ':'), allow_nan=False).encode()+b'\n' for x in records))
        trial, at, frames = fast.load(path)
        for role, records in tcp.items():
            (path / (role+'.log')).write_bytes(b''.join(
                json.dumps(x, separators=(',', ':'), allow_nan=False).encode()+b'\n'
                for x in records if x['k'] != 'fast'))
        name, start, events = base.read(path)
    need((trial, at) == (name, start), 'mixed schedules')
    return trial, at, frames, events


def primary(flow, at, events):
    tx = base.reconstruct(flow, at, events)
    for x in tx:
        i = x['i']
        y = events['rx'].get((flow, i))
        yield dict(i=i, s=x['s'], w=x['w'], a=x['a'], rx=y['r'] if y else None,
                   r=x['reply'], ok=x['status']=='ok', due=at+i*base.STEP,
                   connected=x['c'] if flow.endswith('_new') else None,
                   timeout=x['status']=='timeout', missed=False,
                   ambiguous=x['status'] in ('reset', 'refused', 'closed') or
                   (x['status']=='timeout' and x['stage']=='send'))


def auxiliary(flow, at, frames, revoke, deny):
    tx, rx = frames[flow, 'tx'], frames[flow, 'rx']
    fast.replay(flow, at, revoke, deny, tx, rx)  # port, sequence and time checks
    for i, (s, w, a, r) in enumerate(tx):
        due = at+i*fast.STEP
        ok = r is not None and r < s+SLA
        yield dict(i=i, s=s, w=w, a=a, rx=rx[i][1] if i<len(rx) else None,
                   r=r, ok=ok, due=due, connected=None, timeout=not ok,
                   missed=a>=due+fast.STEP, ambiguous=False)


def first(rows, key, ref):
    ns = min((x[key] for x in rows if x['ok']), default=None)
    return (ns-ref)/1e6 if ns is not None else None


def flow_counts(flow, rows, revoke, deny, grant, lo, hi, delayed):
    aux = flow.endswith('_fast')
    target = flow[:2] in ('ct', 'tw')
    out = dict(flow=flow, target=target, auxiliary=aux, n=len(rows),
               ok=sum(x['ok'] for x in rows), rx=sum(x['rx'] is not None for x in rows),
               sent=sum(x['a'] is not None for x in rows),
               late_replies=sum(x['r'] is not None and not x['ok'] for x in rows),
               schedule_misses=sum(x['missed'] for x in rows),
               max_lag_ms=max(x['s']-x['due'] for x in rows)/1e6)
    # Strict counters retain traffic close to a transition. The primary
    # classification also reports the traditional 5 ms boundary margin.
    for margin, suffix in ((0, '_strict'), (EPS, '')):
        for label, subset in (
            ('pre', [x for x in rows if x['s']+SLA < revoke-margin]),
            ('blocked', [x for x in rows if deny+margin < x['s'] < lo-margin]),
            ('post_grant', [x for x in rows if x['s'] > grant+margin]),
            ('post_allow', [x for x in rows if x['s'] > hi+margin])):
            key = label+suffix
            out[key+'_n'] = len(subset)
            out[key+'_ok'] = sum(x['ok'] for x in subset)
            out[key+'_rx'] = sum(x['rx'] is not None for x in subset)
            if not suffix and label in ('post_grant','post_allow'):
                ref = grant if label=='post_grant' else hi
                out[label+'_first_start_ms'] = first(subset, 's', ref)
                out[label+'_first_reply_ms'] = first(subset, 'r', ref)
                streak = next((subset[j:j+5] for j in range(len(subset)-4)
                               if all(x['ok'] for x in subset[j:j+5])), None)
                out[label+'_stable_start_ms'] = (streak[0]['s']-ref)/1e6 if streak else None
                out[label+'_stable_confirm_ms'] = (streak[-1]['r']-ref)/1e6 if streak else None
        def inside(t):
            return t is not None and deny+margin < t < lo-margin
        for field in ('rx','connected','r'):
            out['during_'+field+suffix] = sum(inside(x[field]) for x in rows)
        out['blocked_sent'+suffix] = sum(inside(x['w']) and x['a'] is not None and
                                         x['a'] < lo-margin for x in rows)
        out['delayed_n'+suffix] = sum(inside(x['w']) and x['a'] is not None and
                                      x['a'] < lo-margin and x['rx'] is not None and
                                      x['rx'] > hi+margin for x in rows)
    # Include messages sent under the deny even when read after release.
    # Acknowledgements for these messages must never count as a new operation.
    if target:
        for x in rows:
            if x['w'] is None or not deny < x['w'] < lo or x['rx'] is None or x['rx'] <= hi:
                continue
            delayed.append(dict(flow=flow, i=x['i'], send_ns=x['w'], send_end_ns=x['a'],
                                receive_ns=x['rx'], reply_ns=x['r'], age_ns=x['rx']-x['w'],
                                under_180ms=x['rx']-x['w']<SLA,
                                before_grant=x['w']<grant,
                                in_count=x['w']>deny+EPS and x['a'] is not None and
                                x['a']<lo-EPS and x['rx']>hi+EPS))
    # Timeouts are observable. Late delivery prevents claiming permanent loss.
    slots = [x for x in rows if x['s']>deny+EPS and x['s']+SLA<lo-EPS]
    out['full_deny_n'] = len(slots)
    out['full_deny_timeouts'] = sum(x['timeout'] for x in slots)
    out['deny_ambiguous'] = sum(x['ambiguous'] for x in slots)
    out['full_deny_never_seen'] = sum(x['timeout'] and x['rx'] is None and x['r'] is None
                                      for x in slots)
    return out


def verify(tcp, revoke_ns, deny_hi_ns, grant_ns, allow_lo_ns, allow_hi_ns, run=None):
    trial, at, frames, events = unpack(tcp)
    need(run is None or run==trial, 'run')
    times = (revoke_ns, deny_hi_ns, grant_ns, allow_lo_ns, allow_hi_ns)
    need(all(base.number(t) for t in times) and
         at<revoke_ns<=deny_hi_ns<grant_ns<=allow_lo_ns<=allow_hi_ns<at+10**10,
         'chronology')
    flows, delayed = [], []
    for f in base.FLOWS:
        flows.append(flow_counts(f, list(primary(f, at, events)), *times, delayed))
    for f in fast.PAIRS:
        rows = list(auxiliary(f, at, frames, revoke_ns, deny_hi_ns))
        flows.append(flow_counts(f+'_fast', rows, *times, delayed))

    summary, failed, uncertain = {}, [], []
    for aux, prefix in ((False,'primary_'),(True,'fast_')):
        group = [d for d in flows if d['auxiliary']==aux]
        target = [d for d in group if d['target']]
        for key in ('n','ok','rx','sent','late_replies','schedule_misses','full_deny_n',
                    'full_deny_timeouts','full_deny_never_seen','deny_ambiguous'):
            summary[prefix+key] = sum(d[key] for d in target)
        for key in ('n','ok','rx','sent'):
            summary[prefix+'witness_'+key] = sum(d[key] for d in group if not d['target'])
        for suffix in ('','_strict'):
            for key in ('during_rx','during_connected','during_r','blocked_sent','delayed_n'):
                summary[prefix+key+suffix] = sum(d[key+suffix] for d in target)
            for phase in ('pre','blocked','post_grant','post_allow'):
                for key in ('_n','_ok','_rx'):
                    name = phase+suffix+key
                    summary[prefix+name] = sum(d[name] for d in target)
        summary[prefix+'delayed_fresh_n'] = sum(x['under_180ms'] and x['in_count']
            for x in delayed if x['flow'].endswith('_fast') == aux)
        for ref in ('grant','allow'):
            for metric,label in (('first_reply','first'),('stable_confirm','stable_confirm')):
                vals = [d['post_'+ref+'_'+metric+'_ms'] for d in target]
                summary[prefix+label+'_all_from_'+ref+'_ms'] = (
                    max(vals) if None not in vals else None)
        for d in group:
            tag = d['flow']+':'
            if d['schedule_misses']:
                uncertain.append(tag+'schedule')
            if not d['pre_n'] or d['pre_n']!=d['pre_ok']:
                uncertain.append(tag+'baseline')
            if not d['target']:
                if d['ok']!=d['n']:
                    failed.append(tag+'witness_interruption')
                continue
            if d['during_rx'] or d['during_connected'] or d['during_r']:
                failed.append(tag+'communication_during_deny')
            elif d['during_rx_strict'] or d['during_connected_strict'] or d['during_r_strict']:
                uncertain.append(tag+'deny_edge')
            if d['full_deny_n']<5 or d['deny_ambiguous'] or d['full_deny_timeouts']!=d['full_deny_n']:
                uncertain.append(tag+'deny_window')
            for phase in ('post_grant','post_allow'):
                if d[phase+'_n']<5:
                    uncertain.append(tag+phase+'_coverage')
                if d[phase+'_ok']!=d[phase+'_n']:
                    failed.append(tag+phase+'_interruption')
                elif d[phase+'_strict_ok']!=d[phase+'_strict_n']:
                    uncertain.append(tag+phase+'_edge')
    # Delayed delivery is preserved separately. No inference about rejection
    # or execution by a business application is possible from an echo.
    verdict = 'FAIL' if failed else 'INCONCLUSIVE' if uncertain else 'PASS'
    return dict(run=trial, at_ns=at, flows=flows, summary=summary, delayed=delayed,
                anomalies=failed+uncertain, failed=failed, uncertain=uncertain,
                verdict=verdict)
