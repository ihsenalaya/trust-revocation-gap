"""Read-only diagnostic of TCP recovery, conditioned on the original verified results.
The client deadline is unchanged. Never combine these two distinct protocol strata.
No payload, user identifiers, endpoint names or network addresses in output.
"""
def replay(run, fetch, opening_hash, result_hash):
    global STAGE
    opening=fetch("opening.json")
    raw=fetch("result.json")
    need(sha(opening)==opening_hash and sha(raw)==result_hash)
    r=decode(raw)
    need(r['run_id']==run and decode(opening)['run_id']==run and r['in_matrix'] is False)
    need(r['completed'] and r['block'] and r['restore'])
    events=[]
    marks=[]
    for i,rec in enumerate(r["parts"]):
        need(rec["name"]=="part-%03d.json.gz"%i)
        chunk=fetch(rec["name"])
        need(len(chunk)==rec["bytes"] and sha(chunk)==rec["sha256"])
        data=gzip.GzipFile(fileobj=io.BytesIO(chunk)).read(4194305)
        need(len(data)<4194305)
        page=decode(data)
        need(page["first"]==len(events) and page["marks"][:len(marks)]==marks)
        need(len(page["events"])==rec["records"])
        events+=page["events"]
        marks=page["marks"]
    STAGE="bounds"
    need(len(events)==r['events'] and len(marks)==r['marked'])
    reset,=[x['item'] for x in marks if x['label']=='restore']
    q=reset["events"][4]
    need(q['verb']=='PATCH' and q['status']==200)
    idx={}
    ends=[]
    for e in events:
        if e['event']=='end':
            need(e['completed'] and not e['rejected'])
            ends.append(e['role'])
        if e['event'] not in ('sample','received','responded','late_response'):continue
        k=e['number'],e['event']
        need(k not in idx)
        idx[k]=e
    need(sorted(ends)==['client','target','witness'])
    out={'run':run,'sha':result_hash,'events':len(events),'complete_peers':len(ends),'flows':{}}
    STAGE="recovery"
    for rank,name in enumerate(('in_new','in_keep','out_new','out_keep','win_new','win_keep','wout_new','wout_keep'),1):
        a,b,hi=(0,2,'hi_ns') if 'in_' in name else (1,1,'utc_ns')
        start=q['after'][hi]
        rows=[idx[n,'sample'] for n in range(rank,3041,8)]
        need(all(s['tick']==i and s['flow']==name and s['attempted'] for i,s in enumerate(rows)))
        pre=[s for s in rows if s['tick']<5]
        need(all(s['status']=='ok' for s in pre))
        after=[s for s in rows if s['start'][a]>start and s['end'][b]<=start+15000000000]
        need(after and rows[-1]['start'][a]>start+15000000000)
        if name.endswith('_keep'):
            for key in ('local_port','conn','peer_conn','peer_session'):
                need(pre[0][key] and len(set(s[key] for s in rows))==1)
            need(sum(s['connected'] is not None for s in rows)==1)
        for s in after:
            for k in ('received','responded','late_response'):
                ev=idx.get((s['number'],k))
                if ev:need(ev['nonce']==s['nonce'] and ev['conn']==s['conn'] and ev['flow']==name)
        def count(k):return sum((s['number'],k) in idx for s in after)
        out['flows'][name]=dict(n=len(after),unique_connections=len(set(s['conn'] for s in after)),
            newly_connected=sum(s['connected'] is not None for s in after),
            written=sum(s['sent'] is not None for s in after),seen=count('received'),answered=count('responded'),
            late=count('late_response'),ok=sum(s['status']=='ok' for s in after),
            waiting_response=sum(s['status']=='timeout' and s['phase']=='response' for s in after),
            same_original_socket=name.endswith('_keep'),utc_descriptive=(a==1))
    return out
try:
    BLOB=msi("https://storage.azure.com/")
    runs=[replay("p2a02",previous,"6ff59b8faa742a6897e2aee10dac62eb3d5e9971498a95392136f1171ff5bbc2","84260717f5735e54f04b36d299125bca9725655b6627dcd5a5c2456f709bb5c8"),
          replay("p2c01",read,"d2ee5be90d5c9c9ca33d0023930b7faba8b2a0b110ab8c94a00f052909b17d24","1aaed4396979b9c46dc7dc853173878b4ec99428904d4f5e48010746f101c34c")]
    print("Q1REVIEW",json.dumps({'window_ns':15000000000,'copies_per_run':2,'runs':runs},sort_keys=True,separators=(',',':')))
except Exception as exc:
    import traceback
    print("Q1ERROR",STAGE,type(exc).__name__,traceback.extract_tb(exc.__traceback__)[-1].lineno)
    raise RuntimeError(STAGE) from None
