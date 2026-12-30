# SPDX-License-Identifier: Apache-2.0
# Executed only in the Azure archive reader, after validating native evidence.
def timing(rows,ops,reads,ctx,strategy,corrected):
    global STAGE
    STAGE='deadlines'
    need(strategy in ('Adaptive','PeriodicUniform'))
    tau=(9 if strategy=='Adaptive' else 6)*S
    periods={'High':4500000000,'Medium':6*S,'Low':9*S}
    start,end,got={},{},{}
    for r in rows:
        k=r.get('request_id')
        if r['event']=='trg31_multi_dispatch':
            need(k not in start)
            start[k]=r
        if r['event']=='trg31_multi_end':
            need(k not in end)
            end[k]=r
        if r['event']=='trg31_multi_source':
            need(r['collector_id'] not in got)
            got[r['collector_id']]=k
    need(start and set(start)==set(end))
    need(all(k in got for k in [x['request_id'] for x in reads]))
    # Match exactly the two edge observations and the status condition of P5.
    groups=collections.defaultdict(list)
    for r in reads:
        k=got[r['request_id']]
        slot=list(SLOTS)[start[k]['slot']]
        first=r['start']['utc_ns']//S
        last=(r['end']['utc_ns']+200000000)//S
        if any(ctx['evidence'][slot].get(t)==r['record']['statement']['status'].upper()
               for t in range(first,last+1)):
            groups[slot].append((r['end']['mono_ns'],k))
    need(set(groups)==set(SLOTS))
    origin,cut=ctx['origin'],ctx['cut']
    by=collections.defaultdict(list)
    for slot,items in groups.items():
        level=SLOTS[slot]
        period=periods[level] if strategy=='Adaptive' else tau
        v=sorted(items)
        before=[x for x in v if x[0]<=origin]
        need(before)
        edges=before[-1:]+[x for x in v if origin<x[0]<cut]+[x for x in v if x[0]>=cut][:1]
        for (t,k),(u,j) in zip(edges,edges[1:]):
            a,b=end[k],start[j]
            need(a['class']==b['class']==level and a['slot']==b['slot'] and u>t)
            anchor=a['start_ns'] if corrected else a['end_ns']
            linked=(a['due_ns']==b['due_ns'])
            normal=(a['result']=='ok' and a['source_calls']==1 and a['source_bad_http']==0)
            exact_due=(a['due_ns']-anchor==period)
            work=a['duration_ns']
            wait=b['wait_ns']
            # No UTC subtraction across machines. The residual is a measured
            # change of offset from dispatch to end-of-read, plus clock noise.
            residual=(u-t)-period-(0 if corrected else work)-wait
            by[level].append((u-t,work,wait,residual,linked,normal,exact_due))
    def summarize(v):
        need(v)
        match=[x for x in v if all(x[4:])]
        def stats(i):
            ns=[x[i] for x in match]
            return None if not ns else dict(min=min(ns),median=median(ns),max=max(ns),sum=sum(ns))
        return dict(n=len(v),over_tau=sum(x[0]>tau for x in v),matched=len(match),
                    due_reused=sum(x[4] for x in v),one_read=sum(x[5] for x in v),
                    expected_anchor=sum(x[6] for x in v),gap_ns=stats(0),processing_ns=stats(1),
                    wait_ns=stats(2),residual_ns=stats(3))
    return dict(anchor='start' if corrected else 'end',tau_ns=tau,
                classes={level:summarize(v) for level,v in by.items()})
