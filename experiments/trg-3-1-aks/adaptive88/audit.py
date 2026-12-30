#!/usr/bin/env python3
"""Aggregate the sealed public HG replays. No raw per-request claim."""
from pathlib import Path
from collections import Counter, defaultdict
from hashlib import sha256
import csv, json, sys

base=Path(__file__).resolve().parents[1]/'runs/p5-direct'
frozen={
 'r05-r07': '4d8e846f868f8aa7c21b0051bb81b1fa351d0d96a7117286f241b71e51989609',
 'r08-r10':'d8930c2c6606ae5cfef9eff8afba9cc0611bd82da525ffc221c661206dff23ef',
}
def need(x):
    if not x:
        raise ValueError('replay inconsistency')
rows=defaultdict(Counter)
units=set()
prev="074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18"
for folder,pin in frozen.items():
    raw=(base/folder/'rejeu.json').read_bytes()
    need(sha256(raw).hexdigest()==pin)
    doc=json.loads(raw)
    need(doc['summary']['verdict']=='VERIFIED' and len(doc['pairs'])==3)
    for p in doc['pairs']:
        need(p['verdict']=='VERIFIED' and p['copies']==p['verified_arms']==2 and p['previous']==prev)
        prev=p['sha']
        need({a['strategy'] for a in p['arms']}=={'Adaptive','PeriodicUniform'})
        for a in p['arms']:
            need(a['verified'] and a['unit'] not in units and a['signatures']==24)
            units.add(a['unit'])
            t=a['multi']['timing']
            need(t['anchor']=='start' and a['costs']['nominal']['gets']==sum(c['gets'] for c in a['classes'].values()))
            for level,c in a['classes'].items():
                detail=t['classes'][level]
                b=detail['late_breakdown']
                need(c['gaps']==detail['n'] and c['over_tau']==detail['over_tau']==b['late'])
                if not b['late']: b=Counter(b) # Sum over the empty set only.
                r=rows[(a['strategy'],p['budget_cpm'],level)]
                r.update(arms=1,events=c['n'],by10=c['horizons']['10']['by'],gets=c['gets'],
                         intervals=c['gaps'],over_tau=c['over_tau'],linked=b['matched_late'],
                         excess_ns=b['excess_ns'],wait_ns=b['wait_ns'],work_added_ns=b['work_added_ns'],
                         delta_pre_get_lo_ns=b['delta_pre_get_lo_ns'],delta_pre_get_hi_ns=b['delta_pre_get_hi_ns'],
                         delta_get_ns=b['delta_get_ns'],residual_lo_ns=b['dispatch_residual_lo_ns'],
                         residual_hi_ns=b['dispatch_residual_hi_ns'])
                r['max_gap_ns']=max(r['max_gap_ns'],c['max_gap_ns'])
                r['tau_s']=c['tau_s']
need(len(units)==12)
writer=csv.writer(sys.stdout,lineterminator='\n')
cols=list(next(iter(rows.values())))
writer.writerow(['strategy','budget','priority',*cols])
for key,r in sorted(rows.items()):
    writer.writerow([*key,*(r[k] for k in cols)])
