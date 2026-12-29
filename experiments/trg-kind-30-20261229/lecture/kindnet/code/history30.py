"""Historique publié -> projections sans identifiants -> inférence par intervalles. Stdlib."""
import argparse, csv, hashlib, json
from pathlib import Path
from statistics import median, mean
from datetime import datetime
from itertools import product
from collections import Counter, defaultdict

import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import receipt30, plot30
NS=10**9
END=['api_first','api_confirmed','cri_first','cri_confirmed','linux_initial','linux_global']
PROFILES=('default','grace0','sigterm')
NUM='block recovered width_ns global_confirmed original_s extra_s first_anchor_covered legacy_covered covered rearmed censored replacement_uids unbound last_covered_count last_absent_count reversed_utc negative_positive active'.split()
BANDS='controller decision patch eviction_first eviction_last available state get span api_replacement_last_minus_confirmation cri_replacement_last_minus_confirmation'.split()
BANDS += [p+'_minus_t0' for p in END]
RAW='stratum profile status evidence api_group cri_group'.split()
def check(x,why='inconsistent receipt'):
    if not x: raise ValueError(why)
def write(path,rows):
    with path.open('x',encoding='utf-8',newline='') as f:
        out=csv.DictWriter(f,fieldnames=rows[0],lineterminator='\n')
        out.writeheader()
        for row in rows:
            out.writerow({k:json.dumps(v,separators=(',',':')) if isinstance(v,(list,dict)) else v for k,v in row.items()})
def keyed(data,key):
    out={r[key]:r for r in data}
    check(len(out)==len(data),'duplicate key')
    return out
def key(r):
    return r['stratum'],int(r['block']),r['profile']
def project(source,dest):
    dest.mkdir()
    with (dest/'status.json').open('x') as out:
        json.dump(receipt30.extract(source),out,sort_keys=True,indent=2)
        out.write('\n')
    hashes={}
    def read(rel):
        raw=(source/rel).read_bytes()
        hashes[rel]=hashlib.sha256(raw).hexdigest()
        return list(csv.DictReader(raw.decode('utf-8-sig').splitlines()))
    history=keyed(read('historique/p14-trials.csv'),'attempt')
    new=read('export/p14/trials.csv')
    cov=keyed(read('export/coverage.csv'),'trial')
    log=keyed(read('export/attempts.csv'),'attempt')
    old=read('synthese/p14/essais.csv')
    rows={}
    for r in old:
        g,b,p=key(r)
        if g.startswith('qualification_'):continue
        check((g,b,p) not in rows and p in PROFILES and r['included']=='1')
        trial=f'p1-long-{b:02}' if g.endswith('long') else f'p4-b{b:02}-{p}'
        if not g.startswith('supplementary'):
            c=cov[trial]
            check(c['outcome']==r['status']==log[c['attempt']]['status'] and
                  (c['first']=='invalid')==bool(int(r['recovered'])))
        if g.startswith('ref'):
            z=history[c['attempt']]
            check(z['profile']==p and int(z['block'])==b and (z['long']=='True')==g.endswith('long'))
            measurements={k:[round(s*NS) for s in json.loads(z[k])] if z[k] else None
                          for k in BANDS if k.endswith('_minus_t0')}
        else:
            (z,)=[d for d in new if (d['group'],int(d['block']),d['profile'])==(g,b,p)]
            check(z['status']==r['status'] and z['state_evidence']==r['evidence'])
            measurements=json.loads(z['measurements_ns'])
        row={k:r[k] for k in RAW}
        row.update({k:int(r[k]) if r[k] else None for k in NUM})
        row.update({k:json.loads(r[k] or 'null') for k in BANDS})
        for metric in END:check(measurements[metric+'_minus_t0']==row[metric+'_minus_t0'])
        row.update(streams=[],episodes=[],sequences=[])
        rows[g,b,p]=row
    for name,file,numeric,strings,bounds in [
        ('streams','flux','met gaps invalid','stream last_state','last span final_confirmation'),
        ('episodes','episodes-linux','entity initial confirmed span_min_ns','','first last end'),
        ('sequences','sequences','run samples initial other','stream state','first last')]:
        for d in read('synthese/p14/'+file+'.csv'):
            if d['stratum'].startswith('qualification_'):continue
            bits={k:int(d[k]) if d[k] else None for k in numeric.split()}
            bits.update({k:d[k] for k in strings.split()})
            bits.update({k:json.loads(d[k] or 'null') for k in bounds.split()})
            rows[key(d)][name].append(bits)
    early=[{k:float(v) for k,v in d.items() if k!='run'} for d in read('historique/rq2-e1.csv')]
    raw=keyed(read('reference/history/e1.csv'),'rep')
    check(len(raw)==len(early))
    for entry in early:
        e=raw[str(int(entry['rep']))]
        check(e['status']=='ok')
        def relative(k):
            return (datetime.fromisoformat(e[k])-datetime.fromisoformat(e['t0'])).total_seconds()
        first=relative('t_first_no_revoked_digest_running')
        confirmed=relative('t_no_revoked_digest_running')
        seen=relative('t_external_poll_observed_revoked')
        check(confirmed==entry['t0_to_api_s'] and relative('t_state')==entry['marker_minus_t0_s']
              and abs(max(0,confirmed-seen)-entry['post_write_lower_s'])<1e-8 and 0<seen<=first<=confirmed)
        entry.update(first_s=first,external_s=seen,publication_s=relative('t_pub'),available_s=relative('t_available'))
    for file,obj in [('entrees',hashes),('observations',list(rows.values())),('e1',early)]:
        (dest/(file+'.json')).write_text(json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':'))+'\n')

def diff(end,start,w):
    a,b=end[0]-start[1]+w,end[1]-start[0]-w
    check(a<=b)
    return [a,b]
def partition(end,mark,w):
    """E et M sont relatifs à la même publication T dans [0,w]."""
    check(end[0]>0 and end[1]-end[0]>=w and mark[1]-mark[0]>=w)
    points=[((e-m)/(e-t), e-2*m+t) for e,m,t in product(
        (end[0]+w,end[1]),(mark[0]+w,mark[1]),(0,w))]
    ratio,margin=zip(*points)
    return dict(pre=mark,post=diff(end,mark,w),fraction=[min(ratio),max(ratio)],
                dominance='apres' if min(margin)>0 else 'avant' if max(margin)<0 else 'indecidable')
def sec(a):
    return [round(x/NS,9) if x is not None else None for x in a]
def center(seq,scale=NS):
    return [round(median(v)/scale,9) for v in zip(*seq)] or None
def survival(bounds,limit):
    """Enveloppes point par point de la survie empirique, RMST restreinte au même horizon."""
    check(bounds and limit>0 and all(0<=a and (b is None or a<=b) for a,b in bounds))
    finite=[(a,b if b is not None else float('inf')) for a,b in bounds]
    def at(t):
        return [sum(x>t for x in col)/len(finite) for col in zip(*finite)]
    grid=sorted({0,limit}|{v for pair in finite for v in pair if v<=limit})
    curve=[(t,*at(t)) for t in grid]
    rmst=[mean(min(limit,x) for x in col) for col in zip(*finite)]
    check(all(abs(sum((n[0]-v[0])*v[i+1] for v,n in zip(curve,curve[1:]))-rmst[i])<1e-4 for i in [0,1]))
    return curve,rmst
def validate(rows):
    counts=Counter(r['stratum'] for r in rows)
    check(counts==dict(ref_short=45,main_short=45,ref_long=5,main_long=5,supplementary_long=1,supplementary_short=30))
    check(len(set(map(key,rows)))==len(rows))
    for r in rows:
        check(len(keyed(r['streams'],'stream'))==5)
        check({s['stream'] for s in r['streams']}=={'api','linux_worker1','linux_worker2','cri_worker1','cri_worker2'})
        check(r['profile'] in PROFILES and r['status'] in {'ok','failed'})
        check(r['global_confirmed']==bool(r['linux_global_minus_t0']))
        check(all(r[k+'_minus_t0'] for k in END[:-1]))
        check(r['status']=='failed' if r['replacement_uids'] else r['status']=='ok')
        check(r['eviction_first'][0]-r['patch'][1]+r['width_ns']>0)
        check(len({x['entity'] for x in r['episodes'] if x['initial']})==2)
        for channel in ['api','cri']:
            found=[]
            for initial,role in [(1,'initial'),(0,'replacement')]:
                if any(diff(z['last'],r[channel+'_confirmed_minus_t0'],r['width_ns'])[0]>0
                       for z in r['episodes'] if z['initial']==initial):found.append(role)
            check(r[channel+'_group']==('both' if len(found)==2 else found[0] if found else 'no_proof'))
        if not r['stratum'].startswith('ref'):
            if r['stratum'].endswith('short'):
                second='cri_worker'+str(2-(r['block']-1)%2)
                stream=[v for v in r['sequences'] if v['stream']==second]
                check(stream and all(v['state']=='ABSENT' for v in stream),'unexpected activity of second worker')
            check(bool(r['covered'])!=bool(r['censored']))
            check(sum(s['met'] for s in r['streams'])==r['last_covered_count'])
def observation(r):
    last=[max(v) for v in zip(*(z['last'] for z in r['episodes']))]
    event=r['linux_global_minus_t0']
    end=event if event else [last[0],None]
    cause='confirmee' if event else ('liaison_absente' if r['unbound'] else
          'derniere_presence' if r['active'] else 'stabilite_incomplete')
    return dict(stratum=r['stratum'],block=r['block'],profile=r['profile'],verdict=r['status'],
                cause=cause,last_positive_s=sec(last),end_s=sec(end),covered=r['covered'],
                covered_streams=sum(x['met'] for x in r['streams']),missing_binding=r['unbound'],
                returns=r['negative_positive'],api=r['api_group'],cri=r['cri_group'],
                api_last_replacement_s=sec(r['api_replacement_last_minus_confirmation'] or []),
                cri_last_replacement_s=sec(r['cri_replacement_last_minus_confirmation'] or []))
def series(rows):
    for name in sorted(set(r['stratum'] for r in rows)):
        yield name,[r for r in rows if r['stratum']==name]
    for suffix in ('short','long'):
        yield 'combined_'+suffix,[r for r in rows if r['stratum'] in ('main_'+suffix,'ref_'+suffix)]
def analyze(source,dest):
    rows=json.loads((source/'observations.json').read_text())
    validate(rows)
    dest.mkdir()
    status=json.loads((source/'status.json').read_text())
    indexed={key(r):r for r in rows if r['stratum'].split('_')[0] in ('main','supplementary')}
    for row in status['rows']:
        check(row['linked']==(indexed[key(row)]['evidence']=='attributed_put'))
    with (dest/'status.json').open('x') as out:
        json.dump(receipt30.summary(status),out,sort_keys=True,indent=2)
        out.write('\n')
    obs={key(r):observation(r) for r in rows}
    write(dest/'suivi.csv',list(obs.values()))
    limits=[]; curves=[]; phases=[]; detail=[]
    for group,items in series(rows):
        for profile in PROFILES:
            data=[r for r in items if r['profile']==profile]
            if not data:continue
            for kind in ('initial','global'):
                events=[r['linux_'+kind+'_minus_t0'] or [round(obs[key(r)]['last_positive_s'][0]*NS),None] for r in data]
                curve,rmst=survival(events,60*NS)
                head=dict(series=group,profile=profile,linux=kind,n=len(data))
                limits.append(dict(**head,censored=sum(e[1] is None for e in events),rmst60_s=sec(rmst),
                                   median_s=[round(median([a for a,b in events])/NS,9),
                                      round(median([float('inf') if b is None else b for a,b in events])/NS,9)
                                      if sum(e[1] is not None for e in events)>len(events)/2 else None]))
                curves.extend(dict(**head,t_s=t/NS,s_min=lo,s_max=hi) for t,lo,hi in curve)
            for endpoint in END:
                for cut in ('controller','decision','patch','eviction_first','get','state','attributed'):
                    part=[]
                    for r in data:
                        end=r[endpoint+'_minus_t0']
                        if not end or cut=='attributed' and r['evidence']!='attributed_put':continue
                        split=r['state' if cut=='attributed' else cut]
                        z=partition(end,split,r['width_ns'])
                        part.append(z)
                        if not group.startswith('combined'):
                            detail.append(dict(series=group,block=r['block'],profile=profile,endpoint=endpoint,
                                     cut=cut,evidence=r['evidence'],pre_s=sec(z['pre']),post_s=sec(z['post']),
                                     share_post=z['fraction'],dominance=z['dominance']))
                    if not part:continue
                    phases.append(dict(series=group,profile=profile,endpoint=endpoint,cut=cut,
                        n=len(part),excluded=len(data)-len(part),
                        pre_s=center([z['pre'] for z in part]),post_s=center([z['post'] for z in part]),
                        share_post=center([z['fraction'] for z in part],1),
                        **{k:sum(z['dominance']==k for z in part) for k in ('avant','apres','indecidable')}))
    # Les observations non confirmées restent compatibles avec toute date postérieure
    # à la dernière présence certaine. Une borne inférieure peut déjà prouver une dominance.
    allglobal=[]
    for group,items in series(rows):
        for profile in PROFILES:
            data=[r for r in items if r['profile']==profile]
            if not data:continue
            for cut in ('get','state','patch'):
                cats=Counter()
                for r in data:
                    z=r['linux_global_minus_t0']
                    if z:
                        cats[partition(z,r[cut],r['width_ns'])['dominance']]+=1
                    else:
                        lower=max(u['last'][0] for u in r['episodes'])
                        cats['apres' if lower-2*r[cut][1]+r['width_ns']>0 else 'indecidable']+=1
                allglobal.append(dict(series=group,profile=profile,cut=cut,n=len(data),
                    **{k:cats[k] for k in ('avant','apres','indecidable')}))
    write(dest/'global-tous.csv',allglobal)
    write(dest/'dominance.csv',phases)
    write(dest/'partitions.csv',detail)
    write(dest/'survie.csv',curves)
    (dest/'survie.svg').write_text(plot30.render(curves,limits))
    write(dest/'rmst.csv',limits)
    early=json.loads((source/'e1.json').read_text())
    check(len(early)==30 and len(keyed(early,'rep'))==30)
    e1={'n':len(early),'marker_before_t0':sum(x['marker_minus_t0_s']<0 for x in early),
        'median_marker_pct':median(x['marker_ratio_pct'] for x in early),
        'dominant_lower':sum(x['post_write_lower_s']*2>x['t0_to_api_s'] for x in early),
        'post_write_pct':center([[100*r[k]/r['t0_to_api_s'] for k in ('post_write_lower_s','post_write_upper_s')] for r in early],1)}
    e1.update(first_dominant_lower=sum(r['first_s']>2*r['external_s'] for r in early),
              first_post_pct=[100*median(1-r['external_s']/r['first_s'] for r in early),100],
              median_marker_s=median(r['marker_minus_t0_s'] for r in early),
              median_external_s=median(r['external_s'] for r in early))
    (dest/'e1.json').write_text(json.dumps(e1,indent=2)+'\n')
    diag={}
    for r in rows:
        if r['stratum']=='main_short' and r['profile']=='sigterm' and not r['global_confirmed']:
            diag['B'+str(r['block'])]={**obs[key(r)],'streams':r['streams'],'episodes':r['episodes'],'sequences':r['sequences']}
    (dest/'cas.json').write_text(json.dumps(diag,indent=2)+'\n')
if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('mode',choices=('project','analyze'))
    for field in ('source','dest'):a.add_argument(field,type=Path)
    p=a.parse_args()
    (project if p.mode=='project' else analyze)(p.source,p.dest)
