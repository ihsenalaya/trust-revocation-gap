"""Replay all source GETs, including warmup and the end of observation.

Times are relative to the nominal 72 s window. Sliding counts use starts.
Freshness uses corroborated completions per slot, with the original 200 ms
status matching allowance. Public replay checks arithmetic. Only the private
replay verifies the original records and status corroboration on both copies.
"""
import argparse
from bisect import bisect_left
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import types

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare as cmp
from compare import need

S = 10**9
HEADER = ('slot','start_ns','end_ns','corroborated')
REVIEW = '0929eb941c46676a1467c49f1ccac7da348d2ebb0cd81b1e80f297b9bc390377'
LAYOUT = {'h07':'805165fe727a4eef6ea364fe1b6938842245789b23ef5ac3b402083c738c2300',
          'h09':'6ab01f99c69a8593c442bde059a181e54b0c297808e61a99aaa5596070bfb75e'}


def reader(folder, block, aks):
    cmp.pinned(folder/'layout.py', LAYOUT[block])
    path = folder/'review.py'
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    code, n = re.subn(rb'^AKS=Path\(.+?\)$', b'AKS=LOCAL', raw, flags=re.M)
    need(n==1 and hashlib.sha256(code).hexdigest()==REVIEW, 'private review source')
    mod = types.ModuleType('review')
    mod.__file__, mod.LOCAL = str(path), aks
    need('layout' not in sys.modules, 'use a fresh process for each private block')
    exec(compile(code, str(path), 'exec'), mod.__dict__)
    return mod


def project(work, doc, review):
    run, block = doc['run'], doc['block']
    def replica(index):
        path = work/f'copy{index}'/'a88'/run
        need(path.resolve()==path and path.is_dir(), 'copy path')
        return {p.relative_to(path).as_posix():p.read_bytes() for p in path.rglob('*')
                if p.is_file() and not p.is_symlink()}

    # Capture the exact native reader's slot mapping and status evidence.
    native = review.reader
    rows = []
    def traced():
        h = native()
        audit = h.arm_audit
        def arm(files, state, plan, refs, identity):
            result, ctx = audit(files, state, plan, refs, identity)
            subjects = {ref:slot for slot,ref in refs.items()}
            for x in h.lines(files['access']):
                if x['route'] != 'get':
                    continue
                slot = subjects[x['subject']]
                start, end = h.bounds(x)
                first = x['start']['utc_ns']//S
                last = (x['end']['utc_ns']+200_000_000)//S
                status = x['record']['statement']['status'].upper()
                linked = any(ctx['evidence'][slot].get(t)==status for t in range(first,last+1))
                rows.append((slot,start-ctx['origin'],end-ctx['origin'],int(linked)))
            return result, ctx
        h.arm_audit = arm
        return h

    review.reader = traced
    try:
        replay = review.verify(replica(0),replica(1),block,int(run[-2:]),
                               doc['operator_image'],doc['revision'])
    finally:
        review.reader = native
    canonical = lambda obj: json.dumps(obj, sort_keys=True, allow_nan=False)
    need(canonical(replay)==canonical(doc), 'private and public summaries differ')
    return sorted(rows, key=lambda x:x[1])


def peak(t, seconds):
    return max(bisect_left(t, a+seconds*S)-i for i,a in enumerate(t))


def check(rows, a):
    o = a['overhead']
    starts = [x[1] for x in rows]
    need(len(starts)==o['trace_get']==a['reads'] and starts==sorted(starts) and
         len(set(rows))==len(rows) and all(k in cmp.SLOTS and s<=e and c in (0,1)
                                         for k,s,e,c in rows), 'GET identities or order')
    selected = [s for s in starts if 0<=s<72*S]
    need(len(selected)==o['source_get'] and peak(selected,60)==o['peak_get_60s'], 'nominal')
    for w,limit in ((60,120),(72,144)):
        n = peak(starts,w)
        need(n==o[f'trace_peak_{w}s'] and o[f'trace_within_{w}s_budget'] is (n<=limit),
             'rolling peak')
    for level, c in a['classes'].items():
        gaps, missing, count = [], 0, 0
        for slot in (k for k,v in cmp.SLOTS.items() if v==level):
            count += sum(k==slot and 0<=s<72*S for k,s,_,_ in rows)
            ends = [e for k,_,e,ok in rows if k==slot and ok]
            before = [e for e in ends if e<=0]
            after = [e for e in ends if e>=72*S]
            need(before and ends==sorted(set(ends)), 'corroborated GET edges')
            missing += int(not after)
            edges = before[-1:]+[e for e in ends if 0<e<72*S]+after[:1]
            gaps.extend(b-a for a,b in zip(edges,edges[1:]))
        need(count==c['gets'] and missing==c['right_missing'] and len(gaps)==c['gaps'] and
             sum(g>9*S for g in gaps)==c['over_tau'] and max(gaps)==c['max_gap_ns'],
             level+' freshness')
    return len(starts), len(selected), peak(starts,60), peak(starts,72)


def encoded(rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator='\n')
    writer.writerow(HEADER)
    writer.writerows(rows)
    return out.getvalue().encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--work',type=Path)
    parser.add_argument('--block',choices=LAYOUT)
    args = parser.parse_args()
    if args.work and not args.block:
        parser.error('--work requires --block')
    seen = set()
    for block in ([args.block] if args.block else LAYOUT):
        doc = json.loads((HERE/'proof'/(block+'.json')).read_bytes(), object_pairs_hook=cmp.unique)
        a = cmp.checked(block, doc, seen)
        path = HERE/f'gets-{block}.csv'
        need(not path.is_symlink(), 'linked CSV')
        if args.work:
            work = args.work.resolve()
            folder = work.parent/'a32h1' if block=='h07' else work/'a32h9'
            mod = reader(folder, block, work.parent/'git/experiments/trg-3-1-aks')
            rows = project(work, doc, mod)
            check(rows,a)
            data = encoded(rows)
            if not path.exists():
                with path.open('xb') as f:
                    f.write(data)
            need(path.read_bytes()==data, 'changed CSV')
        data = path.read_bytes()
        parsed = csv.reader(io.StringIO(data.decode('ascii')))
        need(tuple(next(parsed))==HEADER, 'header')
        rows = [(k,int(s),int(e),int(c)) for k,s,e,c in parsed]
        need(encoded(rows)==data, 'noncanonical CSV')
        print(block, 'trace nominal peak60 peak72', *check(rows,a), hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
