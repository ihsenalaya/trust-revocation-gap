"""Description conditionnelle. Unité de rééchantillonnage = bloc complet du plan P2."""
import csv,statistics,random,html
from collections import defaultdict,Counter
from gate import rows,read,expect,TERMINAL
KEYS={'creation':'Création API','first_loss':'Première perte','loss_confirmation':'Cinquième perte',
      'first_attributed_event':'Premier paquet attribué','first_attributed_failure':'Première sonde attribuée',
      'attribution':'Cinquième sonde attribuée','removed':'Retrait','recovered':'Retour cible'}
def stats(d,plan,out):
    d=d/'synthese'
    trials={r['id']:r for r in rows(d/'attempts.csv')if r['stage']=='main'and r['status'] in TERMINAL and r['arm']=='quarantine'}
    timeline=rows(d/'timeline.csv')
    shots={}
    for r in timeline:
        if r['id'] not in trials or r['checkpoint'] not in KEYS or r['flow'] not in ('','target'):continue
        point=(r['id'],r['checkpoint'])
        expect(point not in shots,'temps répété')
        shots[point]=(int(r['lower_ns']),int(r['upper_ns']))
    table=[]
    for pl in ('inter','intra','ensemble'):
        group={k:plan[int(r['trial'])-1]['block']for k,r in trials.items() if pl in ('ensemble',r['placement'])}
        blocks=sorted(set(group.values()))
        rng=random.Random(20261227)
        draws=[rng.choices(blocks,k=len(blocks)) for _ in range(10000)] if len(blocks)==10 else []
        for key,label in KEYS.items():
            items={k:shots[k,key] for k in group if (k,key) in shots}
            low=high=lo=hi=''
            if items:
                low,high=[statistics.median(v[i]for v in items.values())for i in [0,1]]
            if draws and items and len(items)==len(group):
                # Descriptive percentile interval over midpoints, conditional on observed units.
                mids=defaultdict(list)
                for k,v in items.items():mids[group[k]].append(sum(v)/2)
                vals=sorted(statistics.median([x for b in sample for x in mids[b]])for sample in draws)
                lo,hi=vals[249],vals[9749]
            table.append(dict(placement=pl,metric=key,n=len(items),documented=len(group),planned=30 if pl=='ensemble'else 15,
                    blocks_with_observation=len(set(group[k]for k in items)),median_lower_ns=low,median_upper_ns=high,
                    bootstrap_midpoint_low95_ns=lo,bootstrap_midpoint_high95_ns=hi))
    with (out/'delais.csv').open('x')as file:
        w=csv.DictWriter(file,fieldnames=table[0].keys(),lineterminator='\n');w.writeheader();w.writerows(table)
    return table
def plot(root,out,plan):
    rows1=rows(root/'export/acquisition/synthese/attempts.csv')
    marks={int(r['trial']):r for r in rows1 if r['stage']=='main'and r['status']in TERMINAL}
    colors={'ok':'#00796c','failed':'#b54528','censored':'#996800','unrun':'#e0e7f0'}
    g=['<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="438" viewBox="0 0 1000 438"><title>Les 40 positions dans leur ordre par bloc</title><rect width="1000" height="438" fill="#f7f9fc"/><g font-family="DejaVu Sans,sans-serif" fill="#172f45"><text x="24" y="35" font-size="21" font-weight="bold">P2 · Ordre réel du plan et issue de chaque créneau</text><text x="24" y="60" font-size="14">Q = quarantaine   /   T = témoin   ·   inter et intra désignent les nœuds kind   ·   pilotes exclus</text>']
    for i in range(10):
        g.append(f'<text x="{64+97*i}" y="96" text-anchor="middle" font-size="14">Bloc {i+1}</text>')
    for i,t in enumerate(plan):
        n=t['trial'];x=20+97*(i//4);y=109+64*(i%4)
        issue=marks[n]['status'] if n in marks else 'unrun'
        color='#fff'if n in marks else '#516479'
        label='Q'if t['arm']=='quarantine'else 'T'
        g.append(f'<g><title>{n:02} · {issue}</title><rect x="{x}" y="{y}" width="88" height="56" rx="6" fill="{colors[issue]}"/><g fill="{color}" text-anchor="middle"><text x="{x+44}" y="{y+22}" font-size="17" font-weight="bold">{n:02}</text><text x="{x+44}" y="{y+42}" font-size="13">{label} · {t["placement"]}</text></g></g>')
    for i,(k,name) in enumerate(zip(colors,['Favorable','Défavorable','Censuré','Sans résultat'])):
        x=24+i*238
        g.append(f'<rect x="{x}" y="394" width="18" height="18" rx="3" fill="{colors[k]}"/><text x="{x+25}" y="409" font-size="15">{name}</text>')
    (out/'matrice.svg').write_text(''.join(g)+'</g></svg>\n')
def margins(root,out):
    g=['<svg xmlns="http://www.w3.org/2000/svg" width="970" height="420" viewBox="0 0 970 420"><title>Marges des flux après notification</title><rect width="970" height="420" fill="#f5f8fc"/><g font-family="DejaVu Sans,sans-serif" fill="#18354b"><text x="24" y="35" font-size="20" font-weight="bold">Marge minimale de fin par ressource · secondes</text><text x="24" y="61" font-size="14">Dernier segment moins borne commune, sur les tentatives d’acquisition avec verdict</text>']
    table=defaultdict(list)
    for r in rows(root/'export/acquisition/veilles.csv'):table[r['stream']].append(int(r['margin_ns'])/1e9)
    for i,k in enumerate(sorted(table)):
        v=min(table[k]);y=87+i*39
        g.append(f'<text x="24" y="{y+17}" font-size="15">{k}</text><rect x="176" y="{y}" width="{v*74:.2f}" height="22" fill="#17647e"/><text x="{183+v*74:.2f}" y="{y+16}" font-size="14">{v:.3f}</text>')
    (out/'marges.svg').write_text(''.join(g)+'</g></svg>\n')
