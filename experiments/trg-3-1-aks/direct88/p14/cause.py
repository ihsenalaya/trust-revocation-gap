"""Reduce signed AKS evidence to non-identifying timing and owner observations."""
import json
import gzip
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
import audit


def reduce(a,b,unit,attempt):
    x=audit.verify(a,b,unit,attempt)
    if not x['replacements']:
        raise ValueError('not-affected')
    d=json.loads(gzip.decompress(a['raw.json.gz']))
    before=[r for r in d['api'] if r['b'][1]<d['t0'][1]][-1]
    ids={p['uid'] for p in before['items']}
    rs={p['rs'] for p in before['items']}
    if len(rs)!=1 or len(ids)!=2:
        raise ValueError('initial')
    lo=d['t0'][1]
    hi=d['commit'][1]
    def delta(start,end):
        return [start-hi,end-lo]
    transport=list(map(json.loads,d['instrument']['transport.jsonl'].splitlines()))
    patches=[t for t in transport if t['start_ns']>=hi and t['method']=='PATCH'
             and t['path'].endswith('/deployments/p14-work') and t['code']==200]
    evictions=[t for t in transport if t['start_ns']>=hi and t['method']=='POST'
               and t['path'].endswith('/eviction') and t['code']==201]
    zero=[r for r in d['api'] if r['desired']==0 and r['a'][1]>=hi and r['scale']=='true']
    repl=[(r,p) for r in d['api'] if r['a'][1]>=hi for p in r['items'] if p['uid'] not in ids]
    linux=[(a0,b0,c) for node in d['nodes'].values() for frame in node['frames']
           for a0,b0,pods,err in (frame['linux'],) if not err and a0[1]-audit.U>hi
           for c in pods if c['running'] and c['uid'] not in ids]
    # An observation is not the lifetime. Report left/right bounds of the
    # last non-empty read on the node with the latest upper bound.
    last=max(linux,key=lambda v:v[1][1]) if linux else None
    def req(seq):
        return delta(seq[0]['start_ns'],seq[0]['headers_ns']) if seq else None
    return dict(unit=unit,raw_sha256=x['raw_sha256'],patch_200_ns=req(patches),
                first_eviction_201_ns=req(evictions),accepted_evictions=len(evictions),
                first_zero_read_ns=delta(zero[0]['a'][1],zero[0]['status_end'][1]) if zero else None,
                first_replacement_api_ns=delta(repl[0][0]['a'][1],repl[0][0]['b'][1]) if repl else None,
                same_replicaset=all(p['rs'] in rs for _,p in repl) if repl else None,
                distinct_new_uids_linux=len({p['uid'] for _,_,p in linux}),
                last_replacement_linux_ns=delta(last[0][1]-audit.U,last[1][1]+audit.U) if last else None,
                linux_confirmation_ns=x['linux_confirm_ns'],strict=x['strict'])
