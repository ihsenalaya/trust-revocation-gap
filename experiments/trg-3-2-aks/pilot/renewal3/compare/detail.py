"""Comptage par génération et mode des connexions à partir des pièces authentifiées."""
import sys
import json
from pathlib import Path
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare as c

CATEGORIES=('response_ok','connect_timeout','response_timeout','response_reset','send_timeout','closed_closed')


def outcomes(tag,flow,phase,counts):
    return dict(run=tag,flow=flow,phase=phase,**{k:counts.get(k,0) for k in CATEGORIES},
                other=sum(v for k,v in counts.items() if k not in CATEGORIES))


def generations(s,r,agent,journal,origin):
    base=(r['live120']['source']['restore']['generation'] if s['variant']=='R3'
          else r['timing']['generation_at_origin'])
    rows=[]
    stop=s['decision_ns']
    begin=s['start_window_ns']
    for gen in range(base+1,s['final_generation']):
        z=journal[gen]
        row=json.loads(z['data']['record'])
        c.need(row['Generation']==gen and row['State']=='TRUSTED','unauthorized renewal')
        low,high=z['pre'][1]-origin,z['post'][1]-origin
        updates=[x for x in agent if x['generation']==gen and x['record_sha256']==z['record_sha256']
                 and x['updated'] and x['applied'] and x['allow'] and not x['expired'] and not x['pending']
                 and x['mono_lo_ns']>=x['active_hi_ns']>=x['active_lo_ns']>0
                 and begin+c.EPS<x['utc_ns']-origin<stop-c.EPS]
        rows.append(dict(run=s['run'],generation=gen,excluded_generation=base,pre_ns=low,post_ns=high,
                    under_traffic=int(low>begin+c.EPS and high<stop-c.EPS),
                    matched=int(stop-121*c.NS+c.EPS<low and high<stop-c.NS-c.EPS) if s['matched'] else None,
                    confirmed=int(bool(updates)),pending=int(any(x['pending'] and x['generation']==gen and
                    begin+c.EPS<x['utc_ns']-origin<stop-c.EPS for x in agent))))
    return rows


def closures(tag,logs,cap,origin):
    obs=[]
    for src,dst in [('client','target'),('target','client')]:
        events=list(logs(cap,dst))
        def keep(e):
            m=e['data']['message']
            return (m['mode'],m['src'],m['dst'])==('persistent',src,dst)
        replies=[e['data'] for e in events if e['kind']=='responded' and keep(e)]
        last=ending=gap=None
        reason='not_identifiable'
        if replies:
            c.need(len({(v['remote_port'],v['message']['connection'],v['server_token']) for v in replies})==1,
                   'persistent connection changed')
            port=replies[-1]['remote_port']
            last=replies[-1]['when']['utc']-origin
            uses={e['data']['message']['connection'] for e in events if e['kind']=='received'
                  and e['data']['remote_port']==port}
            stops=[e for e in events if e['kind']=='socket_end' and e['data']['remote_port']==port]
            if len(stops)==1 and len(uses)==1:
                reason=stops[0]['data']['reason']
                ending=stops[0]['stamp']['utc']-origin
                gap=stops[0]['stamp']['lo']-replies[-1]['when']['hi']
        obs.append(dict(run=tag,flow=src+'_'+dst+'_persistent',last_response_ns=last,
                        end_ns=ending,idle_lower_ns=gap,server_reason=reason))
    return obs


def validate(study,entries):
    s,flows,_=study
    c.need(set(entries)=={'generations.csv','outcomes.csv','closures.csv'},'detail files')
    gs=c.tab(entries['generations.csv'])
    links=c.tab(entries['closures.csv'])
    states=c.tab(entries['outcomes.csv'])
    c.need(all(z['run']==s['run'] for z in gs+links+states),'unrelated data')
    end=s['decision_ns']
    base=gs[0]['excluded_generation']
    c.need(s['prior_generation']<base and [x['generation'] for x in gs]==list(range(base+1,s['final_generation'])),'generation gap')
    for x in gs:
        low,high=x['pre_ns'],x['post_ns']
        c.need(x['excluded_generation']==base and abs(low)<10**15 and abs(high)<10**15 and
               x['under_traffic']==int(low>s['start_window_ns']+c.EPS and high<end-c.EPS)
               and x['matched']==(int(end-121*c.NS+c.EPS<low and high<end-c.NS-c.EPS) if s['matched'] else None)
               and all(x[k] in (0,1) for k in ('confirmed','pending')),'renewal bounds')
    if s['matched']:c.need(sum(g['matched'] for g in gs)==s['matched_trusted_commits'],'matched totals')
    visible=[g for g in gs if g['under_traffic']]
    c.need(s['trusted_commits']-len(visible) in ([0,1] if s['variant']=='R3' else [0]),'native totals')
    c.need(len(links)==2 and {z['flow'] for z in links}=={k for k in c.FLOWS if 'target' in k and k.endswith('_persistent')},'socket keys')
    for z in links:
        c.need(all(v is None or abs(v)<10**15 for k,v in z.items() if k.endswith('_ns')) and
               (z['server_reason']=='not_identifiable' and z['end_ns'] is None and z['idle_lower_ns'] is None
                or z['server_reason'] in ('timeout','reset') and z['idle_lower_ns']>=0 and z['end_ns']>=z['last_response_ns']),'server end')
    c.need(len(states)==len(flows) and {(x['flow'],x['phase']) for x in states}==set(flows),'socket rows')
    totals=[]
    for x in states:
        y=flows[x['flow'],x['phase']]
        fields=(*CATEGORIES,'other')
        c.need(y['failed']==y['n']-x['response_ok'] and all(x[k]>=0 for k in fields)
               and sum(x[k] for k in fields)==y['n'] and x['closed_closed']<=y['n']-y['sent']
               and (x['flow'].endswith('_persistent') or not x['closed_closed']),'socket counts')
    for phase in c.STAGES:
        for actor in ('target','witness'):
            for mode in ('new','persistent'):
                a=[r for r in states if r['phase']==phase and actor in r['flow'] and r['flow'].endswith('_'+mode)]
                if not a:continue
                totals.append(dict(run=s['run'],phase=phase,actor=actor,mode=mode,
                  **{k:sum(flows[r['flow'],phase][k] for r in a) for k in ('n','sent','received','failed')},
                  **{k:sum(r[k] for r in a) for k in fields}))
    strict=dict(run=s['run'],excluded_generation=base,renewal_committed=len(visible),
                confirmed=sum(g['confirmed'] for g in visible),objective=31,
                reached=int(sum(g['confirmed'] for g in visible)>=31),
                pending=s['pending'],unavailable=s['unavailable'],lagged=s['lagged'],expired=s['expired'],
                matched_committed=s['matched_trusted_commits'])
    return strict,totals,links


def get(n):
    path=c.HERE/f'D{n:02d}'
    c.need(path.is_dir() and (path/'SHA256SUMS').is_file(),'detail projection missing')
    entries={p.name:p.read_bytes() for p in path.glob('*.csv')}
    c.seal(path,entries)
    return validate(c.get(n),entries)
