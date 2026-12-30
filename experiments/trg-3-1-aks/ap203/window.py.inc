    # Secondary analysis, no effect on the verdict. The API POST is not
    # directly timestamped in A. Bound it by the decision and GETs.
    STAGE='policy'
    def read_bound(snap):
        ev,=[e for e in snap['events'] if e['resource']=='policies' and e['verb']=='GET']
        need(ev['status']==200 and ev['before'][2]<=ev['headers'][0]<=ev['after'][0])
        return [ev['before'][0]-t0[2],ev['after'][2]-t0[0]]
    first=next((k for k,snap in enumerate(snaps) if snap['policy']),None)
    if first is None:
        return dict(sha=out['sha'],samples=out['samples'],policy_seen=False)
    need(first>0 and not snaps[first-1]['policy'] and len(rules)==1)
    old=read_bound(snaps[first-1])
    new=read_bound(snaps[first])
    gap=[max(0,old[0]),new[1]]
    need(gap[0]<=gap[1])
    summary=dict(sha=out['sha'],samples=out['samples'],run_id='ap203',policy_seen=True,
                 last_absent_get_ns=old,first_present_get_ns=new,
                 rule_creation_from_decision_ns=gap,method='decision_and_get_envelope',flows={})
    for name in flows[:4]:
        f=out['flows'][name]
        def rebase(a):
            if a:return [a[0]-gap[1],a[1]-gap[0]]
        def delta_sample(x):return delta(x,t0,f['local_clock'])
        active=[s for s in samples if s['flow']==name and s['tick']<320 and delta_sample(s['start'])[0]>0
                and delta(s['end'],trusted,f['local_clock'])[1]<0]
        need(len(active)==f['active'])
        after=[s for s in active if delta_sample(s['start'])[0]>gap[1]]
        response=[]
        for s in samples:
            if s['flow']!=name or s['tick']>=320:continue
            ts=s['received'] or event.get(('late_response',s['number']),{}).get('received')
            if ts:response.append(delta_sample(ts))
        need(all(s['attempted'] for s in active))
        summary['flows'][name]=dict(definite_after_rule=len(after),success_after_rule=sum(s['status']=='ok' for s in after),
            overlaps_rule=sum(delta_sample(s['start'])[1]>=gap[0] and delta_sample(s['start'])[0]<=gap[1] for s in active),
            active_receipts=sum(('received',s['number']) in event for s in active),
            late_responses=sum(('late_response',s['number']) in event for s in active),
            attempted_active=len(active),last_reply_t0_ns=max(response) if response else None,last_reply_rule_ns=rebase(max(response)) if response else None,
            t3_rule_ns=rebase(f['t3_ns']),t4_rule_ns=rebase(f['t4_ns']),confirm_rule_ns=rebase(f['confirmation_ns']))
    return summary
