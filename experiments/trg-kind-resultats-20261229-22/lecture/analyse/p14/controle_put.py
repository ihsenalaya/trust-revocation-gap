#!/usr/bin/env python3
"""Contrôle hors ligne de la campagne kindnet terminée. Entrées EXPORT_P14 TRANSITIONS SYNTHESE_P14 DEST."""
import csv
import hashlib
import itertools
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

PROFILES=('default','grace0','sigterm')
END=('api_first','api_confirmed','cri_first','cri_confirmed')
MAIN='main_short'
EXTRA='supplementary_short'
REF='ref_short'
NS=10**9
SEED=20261227
DRAWS=10000

def check(ok,label='contrôle incohérent'):
    if not ok:
        raise ValueError(label)

def alias(kind,*values):
    buf=json.dumps([kind,*values],separators=(',',':'),ensure_ascii=True).encode()
    return kind+'-'+hashlib.sha256(buf).hexdigest()[:16]

def read_csv(path):
    with path.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))

def write_csv(path,rows):
    with path.open('x',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n')
        w.writeheader()
        w.writerows(rows)

def width(x,w):
    return (x[1]-x[0]-w)/1e6

def diff(x,y,w=0):
    check(x and y)
    r=(x[0]-y[1]+w,x[1]-y[0]-w)
    check(r[0]<=r[1])
    return r

def key(x):
    return (x['group'],x['block'],x['profile'])

def link(trials,path):
    by=defaultdict(list)
    for x in read_csv(path):
        if x['series'] not in ('p1','p4') or x['stage']=='pilot':
            continue
        check(x['stage'] in ('main','supplementary') and x['version']=='2.2-kind')
        check(x['state']=='REVOKED' and x['action']=='evict')
        by[alias('a',x['attempt'])].append(x)
    check(set(by)==set(t['attempt'] for t in trials) and len(by)==len(trials)==81)
    out=[]
    for t in trials:
        aid=t['attempt']
        tx=by[aid]
        expected='p1' if t['group'].endswith('_long') else 'p4'
        check(all(x['series']==expected and x['stage']==t['group'].split('_')[0] and
                  x['status']==t['status'] for x in tx))
        check(len({x['uid'] for x in tx})==1 and len({x['reconcile'] for x in tx})==len(tx))
        success=[x for x in tx if x['http']=='200']
        conflicts={x['reconcile'] for x in tx if x['http']=='409'}
        retries=[x for x in success if x['retry_after_conflict']]
        anchored=[x for x in success if not x['retry_after_conflict']]
        check(len(anchored)==1 and len(conflicts)==len(retries))
        check({x['retry_after_conflict'] for x in retries}==conflicts)
        for x in tx:
            check(x['http'] in ('200','409'))
            mono=json.loads(x['write_bounds_ns'])
            if x['http']=='200':
                check(x['evidence']=='attributed' and x['request_rv']!=x['response_rv'])
                check(int(x['request_ns'])<=mono[0]<=mono[1]<=int(x['response_ns']))
            else:
                check(x['evidence']=='conflict' and mono is None)
        first=anchored[0]
        check(int(first['decision_ns'])<=int(first['request_ns']))
        check(json.loads(first['action_methods'])==['PATCH','POST','POST'])
        check(all(not x['decision_ns'] and not json.loads(x['action_methods']) for x in retries))
        w=t['t0_width_ns']
        outer=t['state_outer_ns']; state=t['state_ns']
        narrowed=t['state_evidence']=='attributed_put'
        check(outer[0]<=state[0]<=state[1]<=outer[1])
        delta=None
        if narrowed:
            # Les alias d'UID et de réconciliation divergent entre les deux exports.
            # L'alias d'essai et les deux RV permettent, seuls, le contrôle inter-table.
            matches=[x for x in success if all(alias('v',aid,x[k])==t[k] for k in ('request_rv','response_rv'))]
            check(matches==[first], 'couple RV')
            check(all(t[k] for k in ('reconcile','state_uid','request_rv','response_rv')))
            check(t['patch_in_reconcile']==1 and t['evictions_in_reconcile']==2 and
                  t['status_http']==200 and not t['prior_conflict'])
            write=t['write_ns']
            check(state==[max(outer[0],write[0]),min(outer[1],write[1])])
            check(width(state,w)<width(outer,w))
            bounds=json.loads(first['write_bounds_ns'])
            delta=abs(width(write,w)-(bounds[1]-bounds[0])/1e6)*1000
        else:
            check(t['state_evidence']=='get_bounds' and t['write_ns'] is None and state==outer)
        out.append(dict(group=t['group'],block=t['block'],profile=t['profile'],retry=int(bool(t['retry_of'])),
                   transport_candidates=t['status_candidates'],status_rows=len(tx),status_http200=len(success),
                   status_http409=len(conflicts),http200_after_conflict=len(retries),observed_transition_join=int(narrowed),
                   rv_pair_verified=int(narrowed),get_ms=width(outer,w),state_ms=width(state,w),clock_width_delta_us=delta))
    check(sum(v['transport_candidates'] for v in out)==246)
    check(Counter(v['status_http200'] for v in out)=={1:52,2:25,3:4})
    check(Counter(v['transport_candidates'] for v in out if v['observed_transition_join'])=={1:5,2:6})
    check(all(v['observed_transition_join'] or v['transport_candidates']!=1 for v in out))
    return out

def orders(trials,triplets):
    index=defaultdict(list)
    for x in trials:
        if x['group'] in (MAIN,EXTRA):
            index[x['group'],x['block']].append(x)
    check(len(index)==len(triplets)==25)
    orders=[]
    for g in triplets:
        xs=index[g['group'],g['block']]
        profiles=[x['profile'] for x in xs]
        check(g['complete'] and sorted(profiles)==list(PROFILES) and profiles==g['observed_order'])
        check({x['profile']:x['attempt'] for x in xs}==g['attempts'])
        check(any(x['retry_of'] for x in xs)==g['recovered'])
        orders.append(dict(group=g['group'],block=g['block'],retry=int(g['recovered']),first=profiles[0],
                           second=profiles[1],third=profiles[2]))
    for g in (MAIN,EXTRA):
        seen={tuple(x[k] for k in ('first','second','third')) for x in orders if x['group']==g}
        check(seen==set(itertools.permutations(PROFILES)))
    return orders

def audit_trials(trials,summary):
    table={}
    lookup={key(x):x for x in trials}
    check(len(lookup)==len(trials))
    for r in read_csv(summary/'essais.csv'):
        if r['stratum'] not in (MAIN,REF,EXTRA):
            continue
        k=(r['stratum'],int(r['block']),r['profile'])
        check(k not in table and k[2] in PROFILES)
        w=int(r['width_ns'])
        get=json.loads(r['get']); state=json.loads(r['state'])
        if k[0]!=REF:
            t=lookup[k]
            check(get==t['state_outer_ns'] and state==t['state_ns'] and w==t['t0_width_ns'])
            check(bool(int(r['recovered']))==bool(t['retry_of']) and t['state_evidence']==r['evidence'])
        t0={a:tuple(json.loads(r[a+'_minus_t0'])) for a in END}
        if k[0]!=REF:
            check(all(list(t0[a])==lookup[k]['measurements_ns'][a+'_minus_t0'] for a in END))
        strict=state if k[0]!=REF and lookup[k]['status_candidates']==1 else get
        values={'t0':t0}
        for method,origin in [('GET',get),('native',state),('single_transport',strict),('GET_PUT22',get if k[0]==REF else state)]:
            values[method]={a:diff(t0[a],origin,w) for a in END}
            if method in ('GET','native'):
                suffix='_minus_get' if method=='GET' else '_minus_state'
                check(all(list(values[method][a])==json.loads(r[a+suffix]) for a in END))
        table[k]=(values,bool(int(r['recovered'])))
    check(len(table)==120)
    out={}
    for b in read_csv(summary/'blocs.csv'):
        g=b['stratum']; k=int(b['block'])
        check(g in (REF,MAIN,EXTRA) and int(b['complete'])==1)
        retry=any(table[g,k,p][1] for p in PROFILES)
        check(retry==bool(int(b['recovered'])))
        left,right=[table[g,k,p][0] for p in ('grace0','sigterm')]
        values={m:{a:diff(left[m][a],right[m][a]) for a in END} for m in left}
        for a in END:
            for m,suffix in [('GET','get'),('native','state'),('t0','t0')]:
                check(list(values[m][a])==json.loads(b[a+'_minus_'+suffix]))
        out[g,k]=(values,retry)
    check(len(out)==40)
    return out

def sign(bounds):
    return -1 if bounds[1]<0 else 1 if bounds[0]>0 else 0

def two_sided(pos,neg,ties):
    # Somme exacte des permutations de signes équiprobables, maximisée sur les indécidables.
    n=pos+neg+ties
    sums=list(itertools.accumulate(math.comb(n,i) for i in range(n//2+1)))
    return max(min(1.,sums[min(i,n-i)]*2**(1-n)) for i in range(pos,pos+ties+1))

@lru_cache(maxsize=10)
def draws(lengths):
    rng=random.Random(SEED)
    strata=[]
    for k in lengths:
        start=strata[-1].stop if strata else 0
        strata.append(range(start,start+k))
    return [tuple(i for z in strata for i in rng.choices(z,k=len(z))) for _ in range(DRAWS)]

@lru_cache(maxsize=256)
def ci(data,lengths):
    ix=draws(lengths)
    result=[]
    for col,q in zip(zip(*data),(.025,.975)):
        medians=sorted(statistics.median([col[i] for i in seq]) for seq in ix)
        p=q*(len(ix)-1)
        a=int(p)
        result.append((medians[a]+(p-a)*(medians[a+1]-medians[a]))/NS)
    return result

def panel(blocks,summary):
    control={(r['stratum'],r['cohort'],r['metric']):r for r in read_csv(summary/'signes.csv')
             if r['family']=='api_cri'}
    results=[]
    changes=[]
    for group,options in ((MAIN,('GET','single_transport','native')),(EXTRA,('GET','single_transport','native')),
                         ('combined',('GET','single_transport','GET_PUT22','native'))):
        include=(MAIN,REF) if group=='combined' else (group,)
        for cohort in ('including_recovered','first'):
            selected=[(g,b) for g,b in sorted(blocks) if g in include and
                      (cohort=='including_recovered' or not blocks[g,b][1])]
            sizes=tuple(sum(g==spec for g,b in selected) for spec in include)
            for option in options:
                family=[]
                for method in ('t0',option):
                    for endpoint in END:
                        data=tuple(blocks[k][0][method][endpoint] for k in selected)
                        signs=Counter(map(sign,data))
                        neg,pos,ties=signs[-1],signs[1],signs[0]
                        med=[statistics.median(c)/NS for c in zip(*data)]
                        c=ci(data,sizes)
                        p=two_sided(pos,neg,ties)
                        family.append(dict(group=group,cohort=cohort,model=option,origin=method,metric=endpoint,
                               n=len(data),negative=neg,positive=pos,undecided=ties,median_lo_s=med[0],median_hi_s=med[1],
                               ci95_lo_s=c[0],ci95_hi_s=c[1],p=p))
                        if cohort=='including_recovered' and method not in ('t0','GET'):
                            for k,raw in zip(selected,data):
                                old=blocks[k][0]['GET'][endpoint]
                                check(old[0]<=raw[0]<=raw[1]<=old[1])
                                if raw!=old:
                                    changes.append(dict(group=group,stratum=k[0],block=k[1],model=option,metric=endpoint,
                                       get_lo_s=old[0]/NS,get_hi_s=old[1]/NS,tight_lo_s=raw[0]/NS,tight_hi_s=raw[1]/NS,
                                       sign_get=sign(old),sign_tight=sign(raw)))
                prev=0
                for rank,row in enumerate(sorted(family,key=lambda z:z['p'])):
                    prev=max(prev,min(1.,(8-rank)*row['p']))
                    row['holm8']=prev
                    if (group=='combined' and option=='GET') or (group!='combined' and option=='native'):
                        suffix=('t0' if row['origin']=='t0' else 'get' if option=='GET' else 'state')
                        base=control[group,cohort,row['metric']+'_minus_'+suffix]
                        check(all(int(base[k])==row[k] for k in ('positive','negative','undecided','n')))
                        check(abs(float(base['holm_p'])-prev)<1e-12)
                        for field,target in [('median','median_s'),('ci95','ci95_s')]:
                            check(all(abs(row[field+'_'+side+'_s']-v)<1e-9 for side,v in
                                      zip(('lo','hi'),json.loads(base[target]))),'médianes et IC de contrôle')
                results.extend(family)
    return results,changes

def controls(trials):
    readings=sum(t['signed_reads'] for t in trials)
    witnesses=[z for t in trials for z in t['witness_lifetimes_ns'].values()]
    check(len(witnesses)==162 and all(a<=NS<=b for a,b in witnesses))
    check(all(t['witness_count']==2 and t['control_seconds']>=5 and
              t['signed_reads']>0 and t['unknown_reads']==0 for t in trials))
    check(all(diff(t['evictions_ns'][0],t['patch_ns'][0],t['t0_width_ns'])[0]>0 for t in trials))
    return dict(controlled_trials=len(trials),signed_reads=readings,unknown_reads=0,
                controls_min_s=min(t['control_seconds'] for t in trials),
                witness_count=len(witnesses),witnesses_containing_1s=len(witnesses),
                first_patch_before_eviction=len(trials))

def fmt(v):
    return ('%.3f'%v).replace('.',',').replace('-','−')

def report(links,order,results,changes,ctl):
    selected=[v for v in links if v['observed_transition_join']]
    width_get=fmt(statistics.median(r['get_ms'] for r in selected))
    width_put=fmt(statistics.median(r['state_ms'] for r in selected))
    check(len(selected)==11 and sum(v['status_rows'] for v in links)==147)
    check(Counter(v['group'] for v in selected)=={MAIN:4,EXTRA:6,'supplementary_long':1})
    check(sum(x['status_http409'] for x in links)==33 and sum(x['http200_after_conflict'] for x in links)==33)
    check(sum(x['clock_width_delta_us'] is not None for x in links)==11)
    check(Counter(v['profile'] for v in selected if v['group']==MAIN)=={'default':1,'sigterm':3})
    check(Counter(v['profile'] for v in selected if v['group']==EXTRA)=={'default':2,'sigterm':2,'grace0':2})
    changed={(x['group'],x['block'],x['metric']) for x in changes
             if x['group']!='combined' and x['model']=='native' and x['sign_get']!=x['sign_tight']}
    check(changed=={(g,b,a) for g,b in ((MAIN,24),(EXTRA,7)) for a in ('api_first','api_confirmed')})
    for g in (MAIN,EXTRA,'combined'):
        check(len({(v['negative'],v['positive'],v['undecided']) for v in results
                   if v['group']==g and v['metric']=='api_confirmed' and v['cohort']=='including_recovered'
                   and v['origin'] in ('GET','single_transport')})==1)
    lines=['### RQ2 et RQ3 · Quelle écriture borne l’état révoqué ?','',
        "**11 des 81 essais P1/P4 de reprise hors pilotes** permettent de resserrer l’état observé par un PUT. On en compte 4/45 dans P4 principal, 6/30 dans P4 ciblé, 0/5 dans P1 principal et 1/1 dans P1 ciblé. Les 70 autres conservent les bornes GET.",
        '',
        "La table des transitions contient 147 lignes pour ces essais. Elle relie 114 réponses HTTP 200 à une réconciliation, dont 81 avec un PATCH et deux POST et 33 reprises sans action après 33 conflits HTTP 409. Dans cette table, 52 essais comportent un seul succès. Ce décompte ne détermine pas quelle écriture a produit la version vue par le premier GET révoqué.",
        '',
        "P1/P4 compte 246 PUT réussis dont la requête commence entre la première lecture de la révocation par le contrôleur et la fin du premier GET observant cet état. Cinq essais n’ont qu’un candidat. Dans six autres, le lien à la version observée distingue un PUT parmi deux candidats. Les 11 couples de versions de ressource requête et réponse concordent chacun avec une seule ligne HTTP 200 du même essai. Les exports utilisent des pseudonymes différents pour l’UID et la réconciliation. Pour ces deux clés, le contrôle repose sur le rejeu existant.",
        '',
        f"Sur les 11 essais, la largeur médiane passe de {width_get} ms à {width_put} ms après annulation de la largeur commune de t₀. Seuls trois resserrements principaux et quatre ciblés concernent les profils du contraste `grace0 − sigterm`.",
        '',
        '| Série et origine de l’état | Paires | API confirmée, médiane (s) | − / + / ? | p Holm | CRI confirmé, médiane (s) | p Holm |',
        '|---|---:|---|---:|---:|---|---:|']
    for group,tag in [(MAIN,'P4 principal'),(EXTRA,'P4 ciblé'),('combined','Cumul principal')]:
        for model in ('GET','GET_PUT22' if group=='combined' else 'native'):
            lookup={r['metric']:r for r in results if r['group']==group and r['cohort']=='including_recovered'
                    and r['model']==model and r['origin']==model}
            a,c=lookup['api_confirmed'],lookup['cri_confirmed']
            check(c['positive']==c['n'] and a['positive']==0)
            bounds=lambda z:'['+fmt(z['median_lo_s'])+' à '+fmt(z['median_hi_s'])+']'
            ph=lambda z:('%.4g'%z['holm8']).replace('.',',')
            method='GET' if model=='GET' else 'GET + PUT lié'
            lines.append(f"| {tag} · {method} | {a['n']} | {bounds(a)} | {a['negative']} / {a['positive']} / {a['undecided']} | {ph(a)} | {bounds(c)} | {ph(c)} |")
    lines+=['',
        "Le cumul garde les GET de référence et resserre les bornes uniquement pour les PUT liés de 2.2. Une variante limitée aux cinq candidats uniques conserve les décomptes de signes de la confirmation API obtenus par GET. B24 dans la série principale et B07 dans la série ciblée passent d’indécidable à négatif pour la première absence API et sa confirmation. Ni l’une ni l’autre série ne donne de résultat API significatif au seuil de 5 % depuis l’état borné. Tous les signes CRI restent positifs. Les tests bilatéraux conservateurs utilisent la distribution exacte des permutations de signes, avec correction de Holm sur huit tests par série, cohorte et méthode.",
        '',
        f"Les six ordres de passage apparaissent dans chaque série P4. Dans les 81 essais, le contrôle préalable dure au moins cinq secondes et le premier PATCH précède la première éviction. Les 162 intervalles de durée des témoins incluent une seconde. Les {ctl['signed_reads']} lectures signées ne comportent aucun état inconnu."]
    return '\n'.join(lines)+'\n'

def main():
    n,t,d,dest=map(Path,sys.argv[1:])
    check(not dest.exists(),'destination existante')
    trials=json.loads((n/'trials.json').read_text())
    links=link(trials,t)
    order=orders(trials,json.loads((n/'triplets.json').read_text()))
    blocks=audit_trials(trials,d)
    results,changes=panel(blocks,d)
    ctl=controls(trials)
    text=report(links,order,results,changes,ctl)
    ctl.update(controls_reproduced=48,order_permutations=6,bootstrap_seed=SEED,bootstrap_draws=DRAWS,
       state_models={'GET':'GET pour les deux campagnes',
                     'single_transport':'GET et candidat de transport unique lié en 2.2',
                     'GET_PUT22':'GET et PUT lié en 2.2, GET inchangé pour la référence',
                     'native':'état rejoué de chaque édition, dont le candidat historique isolé en B03'},
       input_sha256={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in
           (n/'trials.json',n/'triplets.json',t,d/'essais.csv',d/'blocs.csv',d/'signes.csv')})
    dest.mkdir(mode=0o700)
    for name,rows in [('put-essais',links),('put-ordres',order),('put-sensibilite',results),('put-changements',changes)]:
        write_csv(dest/(name+'.csv'),rows)
    (dest/'RQ23-put.md').write_text(text,encoding='utf-8')
    (dest/'put-controle.json').write_text(json.dumps(ctl,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(len(links),len(order),len(results),len(changes))
if __name__=='__main__':
    main()
