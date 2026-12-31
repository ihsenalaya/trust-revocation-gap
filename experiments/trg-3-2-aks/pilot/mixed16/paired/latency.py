"""Echo latency at fixed cadence. Public rebuild, optional signed private projection."""
from pathlib import Path
import argparse, base64, json, statistics, sys
from collections import defaultdict
sys.path.insert(0,str(Path(__file__).resolve().parent))
import common as g
import review
from common import EPS,NS,FLOWS,PAIRS,HERE,c,need,tab,emit,readset

LIMIT=180_000_000


def contact(folder, role):
    with (folder/(role+'.jsonl')).open('rb') as src:
        for line in src:
            if line.startswith(b'{'):
                yield json.loads(line)


def project(work,node):
    import project_idle as pr
    sys.path.insert(0,str(HERE.parent/'app'))
    import review_app as app
    old,new=PAIRS[node]
    labels=[f'C{k}' for k in (old,new)]
    d,now=[work/f'trg32-pilot-c-{k}-run' for k in (old,new)]
    inputs=readset(HERE/('inputs-'+node))
    need(review.compare(node,inputs)==readset(HERE/node),'published pair')
    pr.prior(work,old)
    s,=tab(inputs['summary.csv'])
    result,pin=pr.verified(now,new,[s['source_sha256']]*2,[s['prefix_sha256']]*2,'replayed-mixed.json')
    need(pin==s['receipt_sha256'],'replay drift')
    pr.pairing(work,old,new)
    ops,_=app.from_archives(now,result,d)
    artifact=app.HERE/f'C{new}'/'operations.csv'
    if artifact.exists():
        need(artifact.read_bytes()==app.csvout(ops),'application publication drift')
    decisions={(x['src'],x['dst'],x['mode'],x['seq']):x for x in ops}
    need(len(decisions)==3456,'decision inventory')
    slots,delayed=[],[]
    for label,root in zip(labels,(d,now),strict=True):
        folder=root/'reassembled/capture'
        anchor=json.loads((folder/'plan.json').read_bytes())['start_ns']
        ref=label==labels[0]
        receipt=json.loads((root/'replayed-mixed.json' if not ref else root/'replayed-idle.json').read_text('utf-8-sig'))
        need(receipt['attempt']==label and receipt['verified_archive'],'archive')
        signed={v['seq']:v for v in (json.loads(base64.b64decode(x['payload'],validate=True))
                                    for x in contact(folder,'agent'))}
        deny,restore=[signed[receipt['live120']['signed_transitions'][k]['seq']] for k in ('initial','restored')]
        high=restore['active_hi_ns']
        timeline=receipt['live120']['signed_transitions']['restored']['activation_from_origin_ns'][1]
        tables=defaultdict(dict)
        for role in ('client','witness','target'):
            for ev in contact(folder,role):
                what=ev['kind']
                if what not in ('attempt','sent','received','reply','result'):continue
                data=ev['data']
                m=data['message']
                key=tuple(m[k] for k in ('src','dst','mode','seq'))
                bucket=tables[key]
                need(bucket.setdefault('msg',m)==m and what not in bucket,'duplicate or mismatched message')
                bucket[what]=data
        need(len(tables)==6912,'incomplete schedule')
        for f in tab(inputs[label+'-timing.csv']):
            flow=f['flow']
            for i in range(864):
                key=(*flow.split('_'),i)
                row=tables[key]
                start=row['attempt']['begin']
                response=row.get('reply',{}).get('when')
                outcome=row['result']['outcome']
                ok=outcome=='ok'
                approw=decisions.get(key) if not ref else None
                if approw:
                    need(approw['outcome']==outcome,'incorrect application slot')
                hdr=dict(run=label,flow=flow,slot=i)
                if f['first_slot']<=i<f['first_slot']+480:
                    need(not approw or approw['in120']==1,'different slot on application clock')
                    interior=(start['utc']>anchor+timeline+EPS and
                              row['result']['when']['utc']<anchor+timeline+120*NS-EPS)
                    need(not ok or response is not None,'missing response')
                    slots.append(dict(**hdr,edge=int(not interior),success=int(ok),
                        lo_ns=response['lo']-start['hi'] if ok else None,
                        hi_ns=response['hi']-start['lo'] if ok else None,
                        eligible=legitimate(approw)))
                tx,rx=row.get('sent'),row.get('received')
                is_deferred=bool('target' in flow and tx and rx and tx['when']['lo']>deny['active_hi_ns']
                                 and tx['after']['hi']<restore['active_lo_ns'] and rx['when']['lo']>high)
                if approw:need(approw['deferred']==int(is_deferred),'application delivery drift')
                if is_deferred:
                    delayed.append(dict(**hdr,success=int(ok),lo_ns=rx['when']['lo']-start['hi'],
                        hi_ns=rx['when']['hi']-start['lo'],app_age_ns=approw['age_ns'] if approw else None,
                        decision=approw['decision'] if approw else None,executed=approw['executed'] if approw else None))
    return {'slots.csv':emit(slots),'delayed.csv':emit(delayed) if delayed else b''}


def legitimate(row):
    if row is None:return None
    return int(bool(row['current_eligible'] and not row['boundary'] and row['accepted'] and row['executed']))


def distribution(flow,alignment,base,candidate):
    keys=sorted(set(base)&set(candidate))
    pairs=[(base[k],candidate[k]) for k in keys]
    completed=[(x,y) for x,y in pairs if x['success'] and y['success'] and not x['edge'] and not y['edge']]
    selected=[(x,y) for x,y in completed if y['eligible']!=0]
    out=dict(flow=flow,alignment=alignment,planned_ref=len(base),planned_app=len(candidate),common=len(keys),
             fail_ref=sum(not r['success'] for r in base.values()),fail_app=sum(not r['success'] for r in candidate.values()),
             common_success=len(completed),paired=len(selected))
    for sample,values in (
            ('reference',[(x['lo_ns'],x['hi_ns']) for x,y in selected]),
            ('variant',[(y['lo_ns'],y['hi_ns']) for x,y in selected]),
            ('delta',[(y['lo_ns']-x['hi_ns'],y['hi_ns']-x['lo_ns']) for x,y in selected])):
        for j,side in enumerate(('lo','hi')):
            xs=sorted(v[j] for v in values)
            out[f'{sample}_median_{side}_ns']=statistics.median(xs) if xs else None
            out[f'{sample}_p95_{side}_ns']=xs[(95*len(xs)-1)//100] if xs else None
    return out


def summarize(node,files):
    need(set(files)=={'slots.csv','delayed.csv'},'unexpected inputs')
    records=tab(files['slots.csv'])
    late=tab(files['delayed.csv']) if files['delayed.csv'] else []
    need(len(records)==7680,'8 flows per condition')
    inputs=readset(HERE/('inputs-'+node))
    need(review.compare(node,inputs)==readset(HERE/node),'pair outputs')
    labels=[f'C{k}' for k in PAIRS[node]]
    allslots={}
    aged=[]
    for run in labels:
        app=run==labels[1]
        for meta in tab(inputs[run+'-timing.csv']):
            f=meta['flow']
            rs=[r for r in records if r['run']==run and r['flow']==f]
            need([r['slot'] for r in rs]==list(range(meta['first_slot'],meta['first_slot']+480)) and
                 sum(r['edge'] for r in rs)==meta['edge'] and sum(not r['success'] for r in rs)==
                 meta['failed']+meta['edge_failed'],'denominator')
            allslots[run,f]=rs
            for r in rs:
                need(r['edge'] in (0,1) and r['success'] in (0,1) and
                     (r['eligible'] in (0,1) if app and 'target' in f else r['eligible'] is None),'classification')
                need((0<=r['lo_ns']<=r['hi_ns']<=NS if r['success'] else
                     r['lo_ns'] is r['hi_ns'] is None),'latency bracket')
            if 'target' not in f:continue
            ds=[r for r in late if r['run']==run and r['flow']==f]
            need(len(ds)==len({r['slot'] for r in ds})==meta['received_after_reopening'],'delayed completeness')
            for r in ds:
                need(0<=r['slot']<864 and 0<=r['lo_ns']<=r['hi_ns']<=216*NS and r['success'] in (0,1),'age')
                if app:
                    need(r['app_age_ns']>=r['lo_ns'] and r['decision'] in ('expired','not_authorized_at_issue',
                         'duplicate','stale_generation','no_current_grant','accepted') and r['executed'] in (0,1),'outcome')
                else:
                    need(r['app_age_ns'] is r['decision'] is r['executed'] is None,'unobserved reference')
            early=[r for r in ds if r['hi_ns']<LIMIT]
            fresh=[r for r in ds if app and r['app_age_ns']<LIMIT]
            aged.append(dict(run=run,flow=f,delayed=len(ds),rx_lt180=len(early),
                  rx_uncertain=sum(r['lo_ns']<LIMIT<=r['hi_ns'] for r in ds),
                  rx_lt180_echo_ok=sum(r['success'] for r in early),
                  rx_lt180_executed=sum(r['executed'] for r in early) if app else None,
                  gate_lt180=len(fresh) if app else None,
                  gate_lt180_executed=sum(r['executed'] for r in fresh) if app else None,
                  gate_lt180_stale=sum(r['decision']=='stale_generation' for r in fresh) if app else None))
    need(sum(r['delayed'] for r in aged)==len(late),'unmatched delayed')
    groups={f:[f] for f in FLOWS}
    groups.update({role:[f for f in FLOWS if role in f] for role in ('target','witness')})
    out=[]
    for name,flows in groups.items():
        for alignment in ('slot','phase'):
            views=[{(f,r['slot'] if alignment=='slot' else k):r for f in flows for k,r in enumerate(allslots[run,f])}
                   for run in labels]
            out.append(distribution(name,alignment,*views))
    return {'contrasts.csv':emit(out),'age.csv':emit(aged),'LECTURE.md':note(node,labels,out,aged).encode()}


def note(node,labels,out,aged):
    def ms(x):return f'{x/1e6:+.6f}'.replace('.',',')
    def interval(r,q):
        if not r['paired']:return 'indét.'
        return ms(r['delta_'+q+'_lo_ns'])+' à '+ms(r['delta_'+q+'_hi_ns'])
    a,b=labels
    lines=[f'# Nœud {node} · délai de l’écho, {b} moins {a}', '',
       'Les 480 créneaux par flux suivent la réouverture signée de chaque condition pendant 120 s. Les colonnes d’échec couvrent chaque fenêtre entière. Le calcul du délai retient les numéros communs, à distance des frontières, avec une réponse réussie dans les deux essais et, sur la cible instrumentée, une opération éligible exécutée sans transition ambiguë. La référence ne mesure aucune opération applicative.','',
       '| Flux | Échecs '+a+' | Échecs '+b+' | Retenus / communs | Médiane des écarts (ms) | p95 des écarts (ms) |',
       '|---|---:|---:|---:|---:|---:|']
    for r in out:
        if r['alignment']=='slot':
            lines.append(f"| {r['flow']} | {r['fail_ref']}/{r['planned_ref']} | {r['fail_app']}/{r['planned_app']} | {r['paired']}/{r['common']} | {interval(r,'median')} | {interval(r,'p95')} |")
    arm,phase=[r for r in out if r['flow']=='target']
    lines+=['',f"En appariant par ordre depuis la réouverture, {phase['paired']} opérations cible sur {phase['common']} entrent dans le contraste. Médiane {interval(phase,'median')} ms et p95 {interval(phase,'p95')} ms.",
        '', 'Les bornes proviennent des lectures monotones qui encadrent le début de la tentative et la lecture de l’écho. Elles mesurent l’incertitude d’horodatage. Le p95 utilise le rang entier supérieur. Un seul essai par condition ne permet pas de séparer la variation de charge, les échanges TCP, la publication locale du reçu signé et le coût de la validation. Le contraste reste descriptif.',
        '', '## Messages différés stricts',
        '', 'Une écriture doit être intégralement comprise entre les deux activations et être reçue après la réouverture. Le seuil de 180 ms est strict. La réception serveur, la validation applicative et la réponse dans le délai client sont trois événements différents.', '']
    for run in labels:
        def total(k):return sum(r[k] for r in aged if r['run']==run)
        txt=f"- {run} · {total('rx_lt180')} sur {total('delayed')} ont été lus avant 180 ms, dont {total('rx_lt180_echo_ok')} avec un écho à temps. {total('rx_uncertain')} âge(s) à la frontière."
        if run==a:
            txt+=' Exécution non instrumentée.'
        elif total('gate_lt180'):
            txt+=f" Au contrôle, {total('gate_lt180')} avaient moins de 180 ms, dont {total('gate_lt180_stale')} refusés pour génération obsolète et {total('gate_lt180_executed')} exécutés."
        else:
            txt+=' Aucun cas de moins de 180 ms au contrôle. Ce sous-groupe ne permet aucune conclusion sur le filtre de génération.'
        lines.append(txt)
    return '\n'.join(lines)+'\n'


if __name__=='__main__':
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('node',choices=tuple(PAIRS))
    cli.add_argument('--work',type=Path)
    opt=cli.parse_args()
    src=HERE/('latency-inputs-'+opt.node)
    if opt.work:
        rows=project(opt.work,opt.node)
        summarize(opt.node,rows)
        c.seal(src,rows)
    out=summarize(opt.node,readset(src))
    c.seal(HERE/('latency-'+opt.node),out)
    print(opt.node,g.sha(c.manifest(out)))
