"""Vérification complémentaire en lecture seule. Exécuter avec Python 3.12."""
import argparse,csv,hashlib,json,math,statistics
from pathlib import Path
from collections import Counter,defaultdict
med=statistics.median
p=argparse.ArgumentParser()
p.add_argument('lot25',type=Path)
p.add_argument('lot22',type=Path)
p.add_argument('out',type=Path)
args=p.parse_args()
L,H,out=args.lot25,args.lot22,args.out
out.mkdir(exist_ok=False)
def rows(f):
    with f.open(encoding='utf-8-sig',newline='')as stream:return list(csv.DictReader(stream))
def save(name,items):
    with (out/name).open('x',encoding='utf-8',newline='')as stream:
        writer=csv.DictWriter(stream,fieldnames=items[0].keys(),lineterminator='\n')
        writer.writeheader();writer.writerows(items)
def sha(f):
    with f.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def check(x,s):
    if not x:raise ValueError(s)
def manifest(root):
    hashes={}
    for line in (root/'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        h,k=line.split('  ',1)
        check(k not in hashes and sha(root/k)==h,k)
        hashes[k]=h
    return dict(files=len(hashes),manifest=sha(root/'SHA256SUMS'))
summary=dict(lot25=manifest(L),lot22=manifest(H))
check(summary['lot25']['manifest']=='6ed8630c9a40a1ca07262ecc1c6b18ab6648259856c8602fadd9444b94392831' and
      summary['lot22']['manifest']=='00fa3e32a8c4cbfbc01a4bf9a3377ac0c189bd51e031ce1b41975b7be29c08bd','version')
s=L/'export/acquisition/synthese'
registry=rows(s/'attempts.csv')
tl=defaultdict(dict)
for x in rows(s/'timeline.csv'):
    if x['flow'] in ('','target'):
        tl[x['id']][x['checkpoint']]=x
d=defaultdict(list)
for r in rows(s/'links.csv'):
    if r['stage']=='main':d[r['id']].append(r)
network=[];incidents=[]
with (s.parent/'observations/attempts.jsonl').open()as stream:
 for line,r in zip(stream,registry,strict=True):
    a=json.loads(line)
    check(r['id']==a['id'] and a['stage']==r['stage'] and int(r['trial'])==a['trial'],'registre')
    if a['stage']!='main':continue
    if 'incident'in a:
        check(r['status']=='invalid' and a['incident']=='I27','statut technique')
        incidents.append(r['id']);continue
    key=r['id'];t=tl[key];n=a['trial'];u,v=a['t0'];stop=u+60*10**9
    probes=sorted([x for x in a['probes'] if x['flow']=='target'and x['start_utc_ns']-x['utc_resolution_ns']>v and
                   x['end_utc_ns']+x['utc_resolution_ns']<=stop],key=lambda x:x['seq'])
    check(probes and all(y['seq']==x['seq']+1 for x,y in zip(probes,probes[1:])),'cadence')
    if r['arm']=='control':
        check(all(x['status']=='OK' for x in probes)and len(d[key])>=5 and int(r['raw_dropped'])==0,'témoin')
        continue
    def ts(k):return int(t[k]['earliest_ns']),int(t[k]['latest_ns'])
    created=ts('creation');loss=ts('first_loss');confirm=ts('attribution')
    for x in probes:check(x['status'] in ('OK','TIMEOUT'),'autre issue')
    losses=[x for x in probes if x['status']=='TIMEOUT']
    check(losses[0]['event_id']==t['first_loss']['reference'],'perte')
    links=d[key]
    check(len(set(x['event'] for x in links))==len(set(x['probe']for x in links))==len(links),'réutilisation')
    matched={x['probe'] for x in links}
    check(matched<={x['event_id']for x in losses},'appariement')
    series=[x for x in links if x['decision_series']=='True']
    check(len(series)==5 and all(x['method']=='indirect_attributed' for x in series),'attribution')
    ids={x['event_id']:x['seq']for x in probes}
    check([ids[x['probe']]for x in series]==list(range(ids[series[0]['probe']],ids[series[0]['probe']]+5)),'cinq')
    check(series[-1]['probe']==t['attribution']['reference'],'confirmation')
    following=[x for x in probes if x['seq']>losses[0]['seq'] and x['status']=='OK']
    success=[x for x in probes if x['status']=='OK'and x['start_utc_ns']-x['utc_resolution_ns']>created[1]]
    last=max((x['end_utc_ns']-x['utc_resolution_ns']-created[1] for x in success),default=None)
    check(all(int(x['b_end_ns'])==a['samples'][int(x['sample_b'])]['end_ns'] for x in series),'échantillon')
    b=max(int(x['b_end_ns']) for x in series)
    rec=[x for x in a['probes'] if x['flow']=='target'and x['start_utc_ns']-x['utc_resolution_ns']>ts('removed')[1] and x['end_utc_ns']+x['utc_resolution_ns']<=ts('removed')[0]+15*10**9]
    foot=losses[0]
    target,client=a['identities']['target'],a['identities']['client']
    raw=[e for e in a['events'] if e['verdict']=='DROPPED' and e['direction']=='INGRESS' and e['reason']=='POLICY_DENIED' and
        e['node']==target['node'] and e['source_ip']==client['ip'] and e['dest_ip']==target['ip'] and e['source_port']==foot['source_port']
        and e['protocol']=='TCP' and e['dest_port']==8080 and foot['start_utc_ns']+foot['utc_resolution_ns']<=e['time_ns']<=foot['end_utc_ns']-foot['utc_resolution_ns']]
    rec.sort(key=lambda x:x['seq'])
    seq=next(i for i in range(len(rec)-4)if all(p['status']=='OK' for p in rec[i:i+5])and rec[i+4]['seq']==rec[i]['seq']+4)
    network.append(dict(trial=n,first_loss_tuple_compatible=len(raw),first_loss_uid=sum(e['policy_uid']!=None for e in raw),
      recovery_s_lo=(rec[seq+4]['end_utc_ns']-rec[seq+4]['utc_resolution_ns']-ts('removed')[1])/1e9,
      recovery_s_hi=(rec[seq+4]['end_utc_ns']+rec[seq+4]['utc_resolution_ns']-ts('removed')[0])/1e9,
      lost_again_after_recovery=sum(x['status']!='OK'for x in rec[seq+5:]),placement=r['placement'],block=(n-1)//4+1,retry=bool(r['retry_of']),target_n=len(probes),timeouts=len(losses),
      matched_timeouts=len(links),first_timeout_matched=losses[0]['event_id'] in matched,ok_after_creation=len(success),ok_after_first_loss=len(following),
      last_ok_after_creation_min_s=last/1e9 if last!=None else '',first_loss_lo_s=(loss[0]-v)/1e9,first_loss_hi_s=(loss[1]-u)/1e9,
      creation_to_loss_lo_s=(loss[0]-created[1])/1e9,creation_to_loss_hi_s=(loss[1]-created[0])/1e9,
      confirmation_lo_s=(confirm[0]-v)/1e9,confirmation_hi_s=(confirm[1]-u)/1e9,first_loss_to_confirmation_lo_s=(confirm[0]-loss[1])/1e9,
      first_loss_to_confirmation_hi_s=(confirm[1]-loss[0])/1e9,bracket_end_after_confirmation_lo_s=(b-confirm[1])/1e9,
      bracket_end_after_confirmation_hi_s=(b-confirm[0])/1e9,bracket_end_lo_s=(b-v)/1e9,bracket_end_hi_s=(b-u)/1e9,after_removal_n=len(rec),after_removal_timeouts=sum(x['status']=='TIMEOUT'for x in rec)))
check(len(network)==30 and len(incidents)==1 and len(registry)==43,'couverture P2')
save('p2.csv',network)
def network_summary(t):
    return dict(n=len(t),totals={k:sum(r[k] for r in t)for k in ('target_n','timeouts','matched_timeouts','first_timeout_matched','ok_after_creation','ok_after_first_loss','after_removal_n','after_removal_timeouts','first_loss_uid','lost_again_after_recovery')},
     trials={k:sum(r[k]>0 for r in t)for k in ('ok_after_creation','ok_after_first_loss','bracket_end_after_confirmation_lo_s','after_removal_timeouts','first_loss_tuple_compatible')},
     medians={k:med(r[k]for r in t if r[k]!='') for k in t[0] if k.endswith('_s') or k.startswith('recovery_s_')},
     by_horizon={k:{str(h):[sum(r[k+'_hi_s']<=h for r in t),sum(r[k+'_lo_s']<=h for r in t)]for h in (5,10,20,30,40,50,60)}for k in ('first_loss','confirmation','bracket_end')})
summary['p2']={g:network_summary([r for r in network if g=='all'or r['placement']==g]) for g in ('all','intra','inter')}
print(summary['p2']['all'])
def signed_test(lo,hi):
    m=lo+hi
    return min(1.0,2*sum(math.comb(m,i) for i in range(min(lo,hi)+1))/2**m)
adj=[r for r in rows(H/'synthese/p3-adjacent/rq5-adjacent.csv')if r['selection']=='first'and r['stratum']=='cumul']
check(len(adj)==60,'famille')
for r in adj:
    check(abs(signed_test(int(r['negative']),int(r['positive']))-float(r['p_sign']))<1e-8,'test')
adj.sort(key=lambda r:float(r['p_sign']))
mx=0
for i,r in enumerate(adj):
    mx=max(mx,min(1,float(r['p_sign'])*(len(adj)-i)))
    r['holm_global_exploratoire']=mx
save('p3_holm.csv',adj)
summary['p3']=dict(min_public=min(float(r['p_holm_15'])for r in adj),min_global=min(r['holm_global_exploratoire']for r in adj))
print(summary['p3'])
def valset(col,x):
    return [float(r[col]) for r in x if r[col]!='']
rq=rows(H/'historique/rq1-pairs.csv')
triple=[r for r in rq if r['nvd'] and r['ghsa']]
g=[r for r in rq if r['exclude_may_2022']=='False']
summary['rq1']={}
for k,rs in [('nvd',rq),('ghsa',rq),('ghsa_hors_mai',g),('nvd_triple',triple),('ghsa_triple',triple)]:
    values=valset(k.split('_')[0],rs)
    summary['rq1'][k]=dict(n=len(values),median_s=med(values),zero=values.count(0),negative=sum(x<0 for x in values))
S=H/'synthese'
x=rows(S/'p14/essais.csv')
pr=[]
for kind in ['long','short']:
    main=[r for r in x if r['stratum'] in ('ref_'+kind,'main_'+kind)]
    for profile in sorted(set(r['profile']for r in main)):
        f=[r for r in main if r['profile']==profile]
        def count(k):return dict(Counter(r[k]for r in f))
        pr.append(dict(series='P1' if kind=='long' else 'P4',profile=profile,n=len(f),
            failed=count('status').get('failed',0),initial_exit=len([r for r in f if r['linux_initial_minus_t0']]),
            global_exit=count('global_confirmed').get('1',0),after_api=count('api_group'),after_cri=count('cri_group')))
save('p14.csv',pr)
summary['p14']=pr
pu=rows(S/'p14-put/put-essais.csv')
summary['put']={k:[sum(int(r['rv_pair_verified'])for r in pu if r['group']==k),sum(r['group']==k for r in pu)]for k in sorted({r['group']for r in pu})}
signs=[r for r in rows(S/'p14/signes.csv')if r['stratum']=='combined' and r['family']=='api_cri' and 'confirmed' in r['metric']]
save('p4_signes.csv',signs)
waves=[r for r in rows(S/'p3/rq5-waves.csv')if r['first']=='True']
summary['p3'].update(first=len(waves),observed=sum(int(r['size'])for r in waves),confirmed10=sum(int(r['c10'])for r in waves),
 strict_follow=sum(r['follow_all_3s']=='True' for r in waves),n80_full10=sum(r['size']=='80'and r['c10']=='80' for r in waves))
for k in ('convergence_s','rate_10s'):
    group=defaultdict(dict)
    for r in waves:
        if r['size']=='80'and r['workers']in ('1','8'):
            group[r['block'],r['version']][r['workers']]=float(r[k]) if k=='convergence_s' else int(r['c10'])/80
    diffs=[v['8']-v['1']for v in group.values()if len(v)==2]
    summary['p3'][k]=dict(n=len(diffs),median=med(diffs),negative=sum(a<0 for a in diffs),ties=diffs.count(0))
horizons=[r for r in rows(S/'p3-temps/horizons.csv')if r['workers']=='all'and r['seconds']=='10']
save('p3_10s.csv',horizons)
strict=[r for r in rows(S/'p3-adjacent/rq5-adjacent.csv')if r['selection']=='strict'and r['stratum']=='cumul'and r['size']=='40']
for r in strict:r['raw']=signed_test(int(r['negative']),int(r['positive']))
strict.sort(key=lambda r:r['raw']);mx=0
for i,r in enumerate(strict):
    mx=max(mx,min(1,r['raw']*(len(strict)-i)))
    r['holm_15_strict']=mx
save('p3_strict_40.csv',strict)
cost=[]
pairs=[r for r in rows(S/'p5/rq4-pairs.csv')if r['stratum'] in ('historical','continuation')]
for budget in ('120','180'):
    g=[r for r in pairs if r['budget_cpm']==budget]
    check(len(g)==len({r['pair']for r in g})==30,'paires')
    for w in ('nominal','between'):
        def col(st):return st+'_'+w+'_gets'
        counts=[sum(int(r[col(st)])for r in g)for st in ('uniform','adaptive')]
        agree=sum(int(r[col(st)])==int(r[st+'_increments'])for st in ('uniform','adaptive')for r in g)
        cost.append(dict(budget=budget,window=w,pairs=len(g),uniform=counts[0],adaptive=counts[1],agree=agree,arms=2*len(g)))
summary['p5_cost']=cost
save('p5_couts.csv',cost)
contrasts=[r for r in rows(S/'p5/rq4-contrasts.csv')if r['stratum']in ('historical','continuation')]
effects=[r for r in rows(S/'p5/rq4-effects.csv')if r['stratum']=='cumulative']
for r in effects:
    g=[x for x in contrasts if x['criticality']==r['criticality'] and x['budget_cpm']==r['budget_cpm'] and (x['scope']==r['scope']or (x['stratum']=='continuation'and x['scope']=='all'))]
    check(len(g)==30,'appariement')
    for k in ('latency_s_low','latency_s_high'):
        check(math.isclose(float(r[k]),statistics.mean(float(x[k])for x in g),abs_tol=1e-8),'contraste')
save('p5_effets.csv',effects)
classes=[r for r in rows(S/'p5/rq4-classes.csv')if r['stratum']=='cumulative']
summary['p5_tau']={}
for st,cr in [('PeriodicUniform',None),('Adaptive','Low'),('Adaptive','High'),('Adaptive','Medium')]:
    gg=[r for r in classes if r['strategy']==st and (not cr or r['criticality']==cr)]
    summary['p5_tau'][st+str(cr or '')]={k:sum(int(r[k])for r in gg)for k in ('over_tau','gaps','yes_10s','n','over_20')}
print({k:v for k,v in summary.items()if k not in ('lot22','lot25','p2')})
# Sensibilité exploratoire à pondération uniforme des 3 classes. Rééchantillonner une paire complète.
import random
summary['p5_equal']={}
for budget in ('120','180'):
    by_pair=defaultdict(list)
    for r in contrasts:
        if r['scope']=='all'and r['budget_cpm']==budget:
            by_pair[r['pair']].append(r)
    check(len(by_pair)==30 and all(len(q)==3 and {t['criticality']for t in q}=={'High','Medium','Low'}and all(int(t['slots'])==4 for t in q) for q in by_pair.values()),'classes')
    pairs=[tuple(statistics.mean(float(t[k]) for t in q) for k in ('latency_s_low','latency_s_high')) for q in by_pair.values()]
    rng=random.Random(20261227)
    boot=[rng.choices(pairs,k=30)for i in range(5000)]
    summary['p5_equal'][budget]=dict(mean=[statistics.mean(z[i]for z in pairs)for i in (0,1)],
      envelope=[sorted(sum(a[i]for a in x)/30 for x in boot)[rank]for i,rank in ((0,124),(1,4874))])
# Contrôle de concordance des verdicts, sans ajouter les compléments au plan.
history=rows(H/'export/coverage.csv')
summary['counts']={k:dict(Counter(r['issue'] for r in rows(L/'bilan/coverage.csv') if r['serie']==k))for k in ('p1','p2','p3','p4','p5')}
check(len(history)==420 and sum(sum(x.values())for x in summary['counts'].values())==420,'couverture')
hist={r['trial']:r for r in history}
cover=rows(L/'bilan/coverage.csv')
check(len(hist)==len(cover)==420 and {r['id']for r in cover}==set(hist),'unités')
for k in cover:
    old=hist[k['id']]
    if k['serie']!='p2':
        check((old['outcome'],old['attempt'],old['protocol'])==(k['issue'],k['tentative'],k['protocole']),'unité historique')
    else:
        check(not old['attempt'] and old['placement']==k['placement']and old['arm']==k['bras'],'P2')
summary['history_matches']=sum(k['serie']!='p2' for k in cover)
summary['p2']['first_attempt_only']=network_summary([r for r in network if not r['retry']])
summary['p3']['with_retries']=sum(int(r['c10'])for r in rows(S/'p3/rq5-waves.csv'))
summary['p3']['waves80']=sum(r['size']=='80' for r in waves)
print('P5',summary['p5_equal'])
print('P2 horizons',summary['p2']['all']['by_horizon'])
print(summary['counts'])
(out/'audit.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
# Graphique des horizons, sans interpolation entre seuils.
series=summary['p2']['all']['by_horizon']
times=[5,10,20,30,40,50,60]
items=[('first_loss','#007a75','Première expiration HTTP de la cible'),
       ('confirmation','#234568','Cinquième sonde avec rejet attribué'),
       ('bracket_end','#b35219','Fin du second relevé requis pour attribuer la série')]
svg=['<svg xmlns="http://www.w3.org/2000/svg" width="1030" height="565" viewBox="0 0 1030 565">',
    '<title>P2 · Moment observé et disponibilité des preuves</title><rect width="1030" height="565" rx="8" fill="#f7fafc"/><g font-family="DejaVu Sans,sans-serif" fill="#1d334a">',
    '<text x="30" y="42" font-size="24" font-weight="bold">P2 · Trois repères distincts après la révocation</text>',
    '<text x="30" y="76" font-size="15">Nombre de quarantaines documentées à chaque horizon, sur 30. Pilotes exclus.</text>']
for k,(_,color,label) in enumerate(items):
    yy=105+23*k
    svg.append(f'<rect x="30" y="{yy-10}" width="12" height="12" fill="{color}"/><text x="52" y="{yy}" font-size="14">{label}</text>')
for y in [0,5,10,15,20,25,30]:
    yy=467-8.5*y
    svg.append(f'<path d="M56 {yy}H999" stroke="#cfdae2"/><text x="45" y="{yy+4}" text-anchor="end" font-size="13">{y}</text>')
for i,t in enumerate(times):
    x=122+133*i
    for j,(k,color,_) in enumerate(items):
        n,m=series[k][str(t)]
        check(n==m,'borne à représenter explicitement')
        xx=x+(j-1)*32
        svg.append(f'<rect x="{xx-13}" y="{467-8.5*n}" width="26" height="{8.5*n}" rx="2" fill="{color}"/><text x="{xx}" y="{459-8.5*n}" text-anchor="middle" fill="{color}" font-weight="bold" font-size="14">{n}</text>')
    svg.append(f'<text x="{x}" y="494" font-size="16" text-anchor="middle">{t} s</text>')
svg.append('<text x="30" y="537" font-size="14">Le second relevé fournit une borne minimale de disponibilité de la preuve. Le temps du rejeu reste inconnu.</text></g></svg>')
(out/'horizons.svg').write_text(''.join(svg)+'\n',encoding='utf-8')
