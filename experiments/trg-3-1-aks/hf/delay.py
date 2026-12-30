# SPDX-License-Identifier: Apache-2.0
# Additional diagnostics after the frozen timing() computation.
_protocol_timing=timing
def timing(rows,ops,reads,ctx,strategy,corrected):
    out=_protocol_timing(rows,ops,reads,ctx,strategy,corrected)
    tau=out['tau_ns']
    starts={x['request_id']:x for x in rows if x['event']=='trg31_multi_dispatch'}
    ends={x['request_id']:x for x in rows if x['event']=='trg31_multi_end'}
    calls={x['collector_id']:x['request_id'] for x in rows if x['event']=='trg31_multi_source'}
    series=collections.defaultdict(list)
    by=collections.defaultdict(collections.Counter)
    def good(x):
        return x['source_calls']==1 and x['result']=='ok' and x['source_bad_http']==0
    for r in reads:
        k=calls[r['request_id']]
        a=starts[k]
        slot=list(SLOTS)[a['slot']]
        first=r['start']['utc_ns']//S
        last=(r['end']['utc_ns']+200000000)//S
        if not any(ctx['evidence'][slot].get(t)==r['record']['statement']['status'].upper()
                   for t in range(first,last+1)):
            by[SLOTS[slot]]['outside_corroboration_full_trace']+=1
            continue
        st=r['start']['mono_ns']
        en=r['end']['mono_ns']
        lo,hi=multi_clock(a['clock'])
        need(en>=st)
        series[slot].append((en,k,lo,hi,st))
    for slot,x in series.items():
        level=SLOTS[slot]
        period={'High':4500000000,'Medium':6*S,'Low':9*S}[level] if strategy=='Adaptive' else tau
        c=by[level]
        v=sorted(x)
        before=[a for a in v if a[0]<=ctx['origin']]
        after=[a for a in v if a[0]>=ctx['cut']]
        c['right_censored']+=int(not after)
        y=before[-1:]+[a for a in v if ctx['origin']<a[0]<ctx['cut']]+after[:1]
        for (t,k,lo,hi,st),(u,j,low,high,next_st) in zip(y,y[1:]):
            c['intervals']+=1
            if u-t<=tau:
                continue
            c['late']+=1
            a,b=ends[k],starts[j]
            anchor=a['start_ns'] if corrected else a['end_ns']
            if not (good(a) and good(ends[j]) and a['due_ns']==b['due_ns']
                    and a['due_ns']-anchor==period and starts[k]['attempt']==1 and b['attempt']==1):
                c['unmatched_late']+=1
                continue
            # Differences within each monotonic domain, never differences of epochs.
            before_get_low=(next_st-st)-(high-lo)
            before_get_high=(next_st-st)-(low-hi)
            delta_get=(u-next_st)-(t-st)
            work=0 if corrected else a['duration_ns']
            w=b['wait_ns']
            excess=u-t-tau
            c['matched_late']+=1
            c['excess_ns']+=excess
            c['period_minus_tau_ns']+=period-tau
            c['work_added_ns']+=work
            c['wait_ns']+=w
            c['delta_pre_get_lo_ns']+=before_get_low
            c['delta_pre_get_hi_ns']+=before_get_high
            c['delta_get_ns']+=delta_get
            c['dispatch_residual_lo_ns']+=excess-(period-tau)-work-w-delta_get-before_get_high
            c['dispatch_residual_hi_ns']+=excess-(period-tau)-work-w-delta_get-before_get_low
            c['late_with_other_ready']+=int(b['ready']>1)
            c['within_tau_without_wait']+=int(excess<=w)
    for level,x in out['classes'].items():
        c=by[level]
        need(c['intervals']==x['n'] and c['late']==x['over_tau'])
        need(c['matched_late']+c['unmatched_late']==c['late'])
        for key in ('matched_late','unmatched_late','late','outside_corroboration_full_trace','right_censored'):
            c[key]+=0
        x['late_breakdown']=dict(c)
    return out
