"""Additional descriptive counts. They never replace the 5 ms primary margin."""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay
from check_tcp import need

def counts(events,ready):
    candidates=[x for x in events if x[0]>ready]
    return (len(candidates),sum(x[1] is not None for x in candidates),
            sum(x[2] is not None and x[2]-x[0]<180_000_000 for x in candidates))

def boundary(r):
    # Reconstruct the individual channel records with no verdict input.
    rows=[row for events in r['tcp'].values() for row in events]
    t0=r['T0_ns']
    lo,hi=r['activation']['lo'],r['activation']['hi']
    start=next(x['at'] for x in rows if x['k']=='start')
    def rel(x):
        return None if x is None else round((x-t0)/1e6,6)
    out=[]
    for f in ('ct_new','ct_keep','tw_new','tw_keep','ct','tw'):
        records=[row for row in rows if row.get('f')==f]
        fast=len(f)==2
        if fast:
            streams={}
            for direction in ('tx','rx'):
                parts=sorted((x for x in records if x['d']==direction),key=lambda x:x['i'])
                events=[]
                for part in parts:
                    need(part['i']==len(events),'gap')
                    for v in part['v']:
                        due=start+20_000_000*len(events)
                        events.append([due+t if t is not None else None for t in v])
                streams[direction]=events
            rx=streams['rx']
            events=[(s,rx[i][1] if i<len(rx) else None,rp) for i,(s,w,a,rp) in enumerate(streams['tx'])]
        else:
            rx={x['i']:x['r'] for x in records if x['k']=='rx'}
            late={x['i']:x['r'] for x in records if x['k']=='late'}
            events=[(x['s'],rx.get(x['i']),late.get(x['i'],x['r'])) for x in records if x['k']=='tx']
        need(len(events)==(350 if fast else 28),'denominator')
        item=dict(run=r['run'],flow=f,n=len(events))
        for label,cut in [('T0',t0+5_000_000),('T2_strict',hi),('T2',hi+5_000_000)]:
            n,received,ok=counts(events,cut)
            item.update({label+'_n':n,label+'_rx':received,label+'_ok':ok})
        item['during_map_n']=sum(lo<=x[0]<=hi for x in events)
        item['during_map_rx']=sum(lo<=x[0]<=hi and x[1] is not None for x in events)
        item['earlier_send_later_rx']=sum(s<=hi and received is not None and received>hi for s,received,_ in events)
        item['earlier_send_later_reply']=sum(s<=hi and reply is not None and reply>hi for s,_,reply in events)
        # Compare actual socket write times with the update interval too.
        if fast:
            times=[(w,a) for s,w,a,reply in streams['tx']]
        else:
            times=[(x['w'],x['a']) for x in records if x['k']=='tx']
        crossing=[(w,a,received,reply) for (s,received,reply),(w,a) in zip(events,times)
                  if s<=hi and received is not None and received>hi]
        item['write_after_update_rx']=sum(w is not None and w>hi and rcv is not None
                for (s,rcv,rp),(w,a) in zip(events,times))
        item['crossing_write_start_ms']=rel(crossing[0][0]) if crossing else None
        item['crossing_write_end_ms']=rel(crossing[0][1]) if crossing else None
        item['crossing_receipt_ms']=rel(crossing[0][2]) if crossing else None
        item['map_lower_ms']=rel(lo)
        item['map_upper_ms']=rel(hi)
        item['last_receipt_ms']=rel(max((x[1] for x in events if x[1] is not None),default=None))
        item['last_reply_ms']=rel(max((x[2] for x in events if x[2] is not None),default=None))
        out.append(item)
    return out

def verify(data, rows):
    index={r['run']:r for r in rows}
    answer=[]
    for r in data:
        values=boundary(r)
        row=index[r['run']]
        for prefix,group in [('',values[:4]),('fast_',values[4:])]:
            for k in ('n','rx','ok'):
                need(sum(g['T2_'+k] for g in group)==row[prefix+'post_T2_'+k], 'T2 mismatch')
        need(sum(g['T0_ok'] for g in values[:4])==row['post_T0_ok'],'T0 mismatch')
        answer.extend(values)
    return answer

if __name__=='__main__':
    data=[replay.read(f) for f in sorted((HERE/'proof').glob('*.json.gz'))]
    tables=replay.derive(data)
    out=verify(data,tables['integrated.csv']+tables.get('runs.csv',[]))
    path=HERE/'boundaries.csv'
    text=replay.table(out)
    if sys.argv[1:]==['--generate']:
        path.write_bytes(text.encode())
    need(path.read_text()==text,'boundary table')
    for key in ('T2_strict_n','T2_strict_rx','during_map_n','during_map_rx','earlier_send_later_rx','earlier_send_later_reply'):
        print(key,sum(x[key] for x in out))
