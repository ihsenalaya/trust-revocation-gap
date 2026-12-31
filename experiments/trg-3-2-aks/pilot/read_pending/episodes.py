"""Timing of fail-closed renewal intervals, independent of packet attribution."""
from collections import Counter


def groups(rows):
    return dict(n=len(rows), connected=sum(x['connected_ns'] is not None for x in rows),
                sent=sum(x['sent_ns'] is not None for x in rows),
                received=sum(x['received_ns'] is not None for x in rows),
                responses=sum(x['reply_ns'] is not None for x in rows),
                ok=sum(x['outcome']=='ok' for x in rows),
                outcomes=dict(sorted(Counter(x['stage']+'_'+x['outcome'] for x in rows).items())))


def traffic(rows, start, end, eps):
    """Only attempts and results entirely inside a time range."""
    return groups([x for x in rows if x['attempt_ns']>start+eps and
                   max(x['result_ns'],x['reply_ns'] or 0,x['received_ns'] or 0)<end-eps])


def active_utc(row):
    # Same boot. Only compare local monotone event timestamps after bracketing.
    return (row['active_lo_ns']+row['utc_ns']-row['mono_hi_ns'],
            row['active_hi_ns']+row['utc_ns']-row['mono_lo_ns'])


def pending(events, journal, origin, end, t0, traces, verifier):
    """No missing episode is a zero-duration renewal. Never pair two generations."""
    need, eps=verifier.need, verifier.EPS
    streams={a+'_'+b+'_'+m:[x for x in traces if
             (x['src'],x['dst'],x['mode'])==(a,b,m)] for a,b in verifier.v.PAIRS for m in verifier.v.MODES}
    episodes=[]
    for i,x in enumerate(events):
        if not x['pending']:
            continue
        need(x['allow'] is False,'pending_grant')
        g=x['generation']
        if i and events[i-1]['generation']==g and events[i-1]['pending']:
            continue
        need(g and x['updated'] is True,'pending_unobserved_start')
        state=journal[g][2]['state']
        eligible=bool(i and events[i-1]['generation']<g and state=='TRUSTED')
        after=next((k for k in range(i+1,len(events)) if not events[k]['pending'] or
                    events[k]['generation']!=g),None)
        left,right=active_utc(x)
        row=dict(generation=g,kind=state,eligible_state_transition=eligible,
                 active_from_origin_ns=[left-origin,right-origin],
                 start_in_probe_window=origin<=x['utc_ns']<=end,
                 signed_pending_samples=(len(events) if after is None else after)-i,
                 close_duration_ns=None,close_from_origin_ns=None,
                 counter_deltas_between_signed_samples=None,operations=None)
        episodes.append(row)
        if after is None:
            row['end']='right_censored'
            continue
        y=events[after]
        row['counter_deltas_between_signed_samples']=verifier.packet_change(x,y)
        if y['generation']!=g:
            row['end']='superseded'
            continue
        if not y['allow']:
            row['end']='denial_retained'
            continue
        need(state=='TRUSTED' and y['updated'] is True and not y['expired'] and
             x['record_sha256']==y['record_sha256'] and x['proof_sha256']==y['proof_sha256'] and
             x['expires_at_ns']==y['expires_at_ns'] and x['deadline_boot_ns']==y['deadline_boot_ns'] and
             y['active_lo_ns']>=x['active_hi_ns'],'renewal_identity')
        row['end']='reopened_same_generation'
        row['close_duration_ns']=[y['active_lo_ns']-x['active_hi_ns'],y['active_hi_ns']-x['active_lo_ns']]
        lo,hi=active_utc(y)
        row['close_from_origin_ns']=[lo-origin,hi-origin]
        if origin<=left<=right<=lo<=hi<=min(t0,end):
            following=min([t0]+[active_utc(z)[0] for z in events[after+1:] if not z['allow']])
            previous=max([origin]+[active_utc(z)[1] for z in events[:i] if z['updated']])
            row['operations']={key:dict(
                before=traffic(xs,previous,left,eps),
                throughout_closure=traffic(xs,right,lo,eps),
                after=traffic(xs,hi,following,eps),
                issued_during_closure=groups([t for t in xs if right+eps<t['attempt_ns']<lo-eps]))
                for key,xs in streams.items()}
            row['observation_bounds_from_origin_ns']=[previous-origin,left-origin,right-origin,
                                                        lo-origin,hi-origin,following-origin]
    return dict(episodes=episodes,observed=len(episodes),
                in_probe_window=sum(x['start_in_probe_window'] for x in episodes),
                status='observed' if episodes else 'none_observed',
                interpretation='counters span samples, not individual packets; groups may overlap across renewals')
