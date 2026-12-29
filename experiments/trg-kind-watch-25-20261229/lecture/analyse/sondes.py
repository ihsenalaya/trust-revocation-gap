"""Comptages descriptifs pendant l’exposition. Pilotes et contrôles instrumentaux exclus."""
from collections import Counter
import statistics
from gate import expect,rows,TERMINAL
from assemble import table,ms,sec
def audit(s,out):
    attempts=[r for r in rows(s/'attempts.csv')if r['stage']=='main'and r['status'] in TERMINAL]
    streams=['target','witness','target_health','witness_health']
    exposure={}
    for r in rows(s/'flows.csv'):
        if r['stage']!='main' or r['period']!='exposure':continue
        key=(r['id'],r['flow'])
        expect(key not in exposure and r['flow']in streams and int(r['n'])==int(r['OK'])+int(r['errors']),'flux dupliqué ou incohérent')
        exposure[key]=r
    data=[]
    for a in attempts:
        group={k:exposure[a['id'],k] for k in streams if (a['id'],k)in exposure}
        total=lambda col:sum(int(r[col])for r in group.values())
        target=group.get('target',{})
        data.append(dict(id=a['id'],trial=a['trial'],placement=a['placement'],arm=a['arm'],status=a['status'],
            outcome=a['p2'],clock_ns=a['clock_span_ns'],streams=len(group),covered=sum(r['coverage']=='True' for r in group.values()),
            n=total('n'),target_n=target.get('n',''),target_timeout=target.get('TIMEOUT',''),
            target_others=int(target['errors'])-int(target['TIMEOUT']) if target else '',
            auxiliary_n=total('n')-int(target.get('n',0)),auxiliary_success=total('OK')-int(target.get('OK',0)),
            probe_cpu_ns=total('cpu_ns') if len(group)==4 else '',probe_error=total('PROBE_ERROR'),
            cadence_breaks=total('cadence_breaks'),rejections=a['raw_dropped'],denials=a['denials'],forwards=a['forwards'],
            attribution=a['attribution_mode'],restored=a['restored'],reason=a['reason']))
    if not data:return 'Aucun essai principal disponible.'
    table(out/'sondes.csv',data)
    t=['| Placement | Bras | Essais | Expirations cible / requêtes | Autres erreurs cible | Succès des trois autres flux |',
       '|---|---|---:|---:|---:|---:|']
    for placement in ('inter','intra'):
        for arm in ('quarantine','control'):
            g=[r for r in data if r['placement']==placement and r['arm']==arm]
            count=lambda k:sum(int(r[k])for r in g if r[k]!='')
            t.append(f"| {placement} | {'Quarantaine' if arm=='quarantine' else 'Témoin'} | {len(g)} | {count('target_timeout')}/{count('target_n')} | {count('target_others')} | {count('auxiliary_success')}/{count('auxiliary_n')} |")
    allcpu=[r['probe_cpu_ns'] for r in data if r['probe_cpu_ns']!='']
    clocks=[int(x['clock_ns'])for x in data if x['clock_ns']!='']
    cpu=sec(statistics.median(allcpu)) if allcpu else '—'
    span=ms(max(clocks)) if clocks else '—'
    t.extend(['',f"Sur les 60 s d’exposition, {sum(x['covered']for x in data)}/{4*len(data)} flux satisfont la couverture attendue. Les {sum(x['n']for x in data)} requêtes incluent {sum(x['probe_error']for x in data)} erreurs de sonde. Les expirations restent des observations HTTP. Seule la chaîne de preuve indépendante permet l’attribution. Le maximum d’amplitude d’horloge est de {span} ms sur {len(clocks)}/{len(data)} essais.",
        '',f"La médiane du temps CPU cumulé des quatre fils de sondage est de {cpu} s par essai sur {len(allcpu)}/{len(data)} essais. Elle exclut le temps d’attente réseau et le coût des autres processus. Ces comptages ne traitent pas les requêtes comme des répétitions indépendantes. [Détail par essai](bilan/sondes.csv)."])
    incidents=[r for r in data if r['status']!='ok']
    if incidents:
        t+=['','Verdicts principaux défavorables ou censurés', '']+[f"- Essai {int(r['trial']):02} · {r['status']} · {r['outcome']} · {r['reason'] or r['attribution']}" for r in incidents]
    return '\n'.join(t)
