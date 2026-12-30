    STAGE="validation"
    need(not r['completed'] and not r['attempted'] and r['phase']=='prequalification' and r['error']=='clock_offset' and not events)
    need(out['sha']=='f24daff5389a00141359452044ba506025aa3e912f3a9a82b2d0662c6caf7e0b' and not entries('publication') and not entries('transition'))
    c={(x['role'],x['control']):x for x in aux}
    need(len(c)==len(aux))
    counts={}
    for role in ('target','client','witness','collector'):
        x=c[role,'pre']['samples']
        need(len(x)==481 and all(lo<=hi for lo,t,hi in x) and all(200000000<=b[0]-a[0]<=300000000 for a,b in zip(x,x[1:])) and x[-1][2]-x[0][0]>=120000000000)
        width=max(t-lo for lo,t,hi in x)-min(t-hi for lo,t,hi in x)
        need(width<=5000000 and r['pre_ns'][role]==width)
        counts[role]=dict(span_ns=width,n=len(x),duration_ns=x[-1][2]-x[0][0])
        if role=='collector':continue
        samples=c[role,'preoffset']['rows']
        need(len(samples)==12)
        ranges=[[q[1]-b[1],q[1]-a[1]] for a,q,b in samples]
        lo=max(a for a,b in ranges);hi=min(b for a,b in ranges)
        ordered=all(a[2]<b[0] and a[1]<=b[1] for a,q,b in samples)
        counts[role].update(offsets_ns=ranges,intersection_ns=[lo,hi],ordered=ordered,accepted=ordered and -5000000<=lo<=hi<=5000000)
    need(any(not v.get('accepted',True) for v in counts.values()))
    out.update(controls=counts,verdict='INCONCLUSIVE',clock='REFUSED')
    return out
