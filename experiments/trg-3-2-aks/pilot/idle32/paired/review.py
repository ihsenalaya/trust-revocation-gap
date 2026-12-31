"""Recheck one complete pair using public, sealed projections only. Standard library."""
from pathlib import Path
import argparse, re, sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as g
from common import EPS, STEP, NS, FLOWS, PAIRS, HERE, c, detail, need, sha, emit, timing, tab

MAIN = {'summary.csv', 'flows.csv', 'recovery.csv', 'milestones.csv', 'diagnostic.csv'}
MORE = {'generations.csv', 'outcomes.csv', 'closures.csv'}
WINDOW = ('first_slot','planned','edge','edge_failed','closed','n','failed','outages',
          'right_censored','late','received','sent')
DENIAL = ('request_write_in_denial','received_under_denial','received_after_reopening',
          'sent_echo_after_reopening','reply_after_reopening','uncertain_receipt_boundary',
          'sent_during_final_denial_and_received')
META = ('connections','connect_calls','T3_ns','T4_begin_ns','T4_confirm_ns','explicit_refusal_ns',
    'matched_final','post_T0_success','last_success_send_ns','last_success_reply_ns','last_reply_ns',
    'inflight_after_T2','issue_boundary_T0','issue_boundary_T2','late_responses','late_after_timeout',
    'received_after_client_failure','echo_after_client_failure','reply_after_client_failure',
    'reply_definitely_after_180ms','reply_boundary_180ms','response_failed_before_arrival')


def check(n, main, more, extra):
    study = c.validate(n, main)
    s, flows, bins = study
    renew, totals, closures = detail.validate(study, more)
    need(s['prior_generation'] == {11:296,13:192,14:0,15:0}[n] and s['duration_s']==216, 'predecessor')
    metrics = tab(extra)
    steps = tab(main['milestones.csv'])
    triplet = all(t['activation_hi_ns'] is not None for t in steps)
    outcomes = {(r['flow'],r['phase']): r for r in tab(more['outcomes.csv'])}
    recovery = {r['flow']: r for r in tab(main['recovery.csv'])}
    high = s['activation_ns']
    valid = high is not None and high+120*NS+EPS < s['decision_ns']
    need(len(metrics)==8 and [r['flow'] for r in metrics]==list(FLOWS), 'complete flow inventory')
    targets = []
    for r in metrics:
        flow=r['flow']
        target='target' in flow
        if target: targets.append(r)
        persistent=flow.endswith('persistent')
        first=flows[flow,'full']
        last=flows[flow,'post_T2']
        need(set(r)==set(('run','flow',*WINDOW,*DENIAL,*META)) and r['run']==s['run'],'columns')
        for k,v in r.items():
            if k not in ('run','flow') and v is not None:
                need(type(v) is int and (abs(v)<=216*NS if k.endswith('_ns') else 0<=v<=864), 'number')
        if valid:
            need(r['first_slot']==(high+STEP-1)//STEP and r['n']+r['edge']==r['planned']==480 and
                 r['edge_failed']<=r['edge'] and r['closed']<=r['failed']<=r['n'] and
                 r['right_censored'] in (0,1) and r['right_censored']<=r['outages']<=r['failed'] and
                 r['late']<=r['failed'] and r['n']-r['failed']<=r['received']<=r['sent']<=r['n']-r['closed'] and
                 r['n']<=flows[flow,'active']['n'] and r['closed']<=outcomes[flow,'active']['closed_closed']
                 and r['failed']<=flows[flow,'active']['failed'] and
                 r['n']-r['failed']<=flows[flow,'active']['n']-flows[flow,'active']['failed'], '120 s window')
        else:
            need(all(r[k] is None for k in WINDOW),'missing window must stay missing')
        need((r['connections']==r['connect_calls']==1 if persistent else
              r['connections']<=r['connect_calls']==864) and
             r['matched_final']<=last['failed']-outcomes[flow,'post_T2']['closed_closed'] and
             r['late_after_timeout']<=r['late_responses'] and
             r['post_T0_success']<=first['n']-first['failed'] and
             r['reply_after_client_failure']<=first['late'], 'flow accounting')
        need(r['last_success_send_ns']<=r['last_success_reply_ns']<=r['last_reply_ns'] and
             (r['last_success_send_ns']>EPS)==bool(r['post_T0_success']), 'last success')
        if target and triplet:
            need(all(r[k] is not None for k in DENIAL) and
                 r['received_under_denial']+r['received_after_reopening']+r['uncertain_receipt_boundary']
                 <=r['request_write_in_denial']<=first['sent'] and
                 r['reply_after_reopening']<=r['sent_echo_after_reopening']<=r['received_after_reopening'],
                 'delayed delivery')
        else:
            need(all(r[k] is None for k in DENIAL), 'inapplicable denial')
        if r['T4_begin_ns'] is None:
            need(r['T4_confirm_ns'] is None, 'incomplete T4')
        else:
            need(target and r['matched_final']>=5 and r['T3_ns'] is not None and
                 r['T4_begin_ns']+NS<=r['T4_confirm_ns'] and r['T4_begin_ns']>s['T2_hi_ns'], 'T4')
        rec=recovery[flow]
        if high is not None:
            ok=flows[flow,'active']['n']-flows[flow,'active']['failed']
            need(bool(ok)==(rec['first_post_activation_ok_from_decision_ns'] is not None), 'recovery')
    need(min((r['T3_ns'] for r in targets if r['T3_ns'] is not None),default=None)==s['T3_ns'], 'first denial')
    for key,summary in (('T4_begin_ns','T4_ns'),('T4_confirm_ns','T4_confirm_ns')):
        v=[r[key] for r in targets]
        need((max(v) if None not in v else None)==s[summary], 'common T4')
    return dict(s=s,flows=flows,recovery=recovery,steps=steps,extra=metrics,renew=renew,totals=totals,
                closures=closures,valid=valid,outcomes=outcomes)


def unpack(n, entries):
    if n in g.PINS:
        main, more = g.reference(n)
    else:
        main={k: entries[k] for k in MAIN}
        if 'blocks.csv' in entries: main['blocks.csv']=entries['blocks.csv']
        more={k: entries[k] for k in MORE}
    return check(n,main,more,entries[f'C{n}-timing.csv'])


def bounds(group):
    if group[0]['n'] is None: return (None, None)
    a=sum(x['failed'] for x in group)
    b=sum(x['edge'] for x in group)
    return (a,a+b)


def metrics(row):
    s=row['s']
    result=[]
    for actor in ('target','witness'):
        for mode in ('new','persistent'):
            group=[x for x in row['extra'] if actor in x['flow'] and x['flow'].endswith(mode)]
            need(len(group)==2,'two directions')
            def total(key):
                return sum(x[key] for x in group) if all(x[key] is not None for x in group) else None
            def phase(key):
                return next((x for x in row['totals'] if
                          x['actor']==actor and x['mode']==mode and x['phase']==key),{})
            low,high=bounds(group)
            result.append(dict(run=s['run'],node=s['node'],actor=actor,mode=mode,
                decision_failed=phase('decision')['failed'],decision_n=phase('decision')['n'],
                active_failed=phase('active').get('failed'),active_n=phase('active').get('n'),
                legacy_failed=phase('matched').get('failed'),legacy_n=phase('matched').get('n'),
                n120=total('n'),failed120=total('failed'),excluded120=total('edge'),
                excluded_failed120=total('edge_failed'),sent120=total('sent'),
                received120=total('received'),closed120=total('closed'),late120=total('late'),
                failed120_min=low,failed120_max=high,full_failed=phase('full')['failed'],full_n=phase('full')['n'],
                final_n=phase('post_T2')['n'],final_closed=phase('post_T2')['closed_closed'],
                final_blocked_pattern=total('matched_final'),final_received=phase('post_T2')['received'],
                **{k:total(k) for k in DENIAL},
                late_whole=total('reply_definitely_after_180ms'),late_uncertain=total('reply_boundary_180ms'),
                replies_after_failure=total('reply_after_client_failure'),
                successes_sent_after_T0=total('post_T0_success')))
    return result


def compare(node, entries):
    first, second = PAIRS[node]
    need(set(entries)-{'blocks.csv'}==MAIN|MORE|{f'C{n}-timing.csv' for n in (first,second)}, 'unexpected inputs')
    left,right=[unpack(n, entries) for n in (first,second)]
    a,b=left['s'],right['s']
    need(a['node']==b['node']==node and a['source_sha256']!=b['source_sha256']
         and a['prefix_sha256']!=b['prefix_sha256'],'pairing')
    baseline,variant=metrics(left),metrics(right)
    delta=[]
    for x,y in zip(baseline,variant,strict=True):
        need((x['actor'],x['mode'])==(y['actor'],y['mode']),'contrast')
        ok=x['n120'] and y['n120']
        delta.append(dict(node=node,reference=a['run'],idle=b['run'],actor=x['actor'],mode=x['mode'],
            change_pp=round(100*(y['failed120']/y['n120']-x['failed120']/x['n120']),6) if ok else None,
            boundary_low_pp=round(100*(y['failed120_min']-x['failed120_max'])/960,6) if ok else None,
            boundary_high_pp=round(100*(y['failed120_max']-x['failed120_min'])/960,6) if ok else None))
    files={'modes.csv':emit(baseline+variant),'changes.csv':emit(delta),
           'renewals.csv':emit([left['renew'],right['renew']]),
           'timings.csv':emit([r for u in (left,right) for r in u['extra']]),
           'markers.csv':emit([r for u in (left,right) for r in u['steps']]),
           'recovery.csv':emit([v for u in (left,right) for v in u['recovery'].values()]),
           'listeners.csv':emit([r for u in (left,right) for r in u['closures']]),
           'controls.csv':emit([a,b])}
    files['LECTURE.md']=note(node,left,right,baseline,variant,delta).encode('utf-8')
    return files


def rate(r):
    return 'indét.' if r['n120'] is None else f"{r['failed120']}/{r['n120']}"


def pairms(lo,hi):
    if lo is None or hi is None:return 'indét.'
    return f'{timing(lo)}–{timing(hi)}'


def num(value):
    return 'indét.' if value is None else str(value)


def loc(v):
    return 'indét.' if v is None else f'{v:+.3f}'.replace('.',',')


def note(node,first,second,ref,variant,deltas):
    l,r=first['s'],second['s']
    lines=[f"# Nœud {node} · {l['run']} et {r['run']}",
        '',"Chaque essai programme 864 créneaux par flux, dans deux sens et deux modes TCP, pour la cible et le témoin. Les échecs ci-dessous sont ceux des 120 s suivant la borne haute signée du rétablissement. Les opérations aux limites de cette fenêtre restent séparées.",'',
        '| Flux | Référence | idle01 | Écart des taux (points) | Sensibilité aux frontières (points) |',
        '|---|---:|---:|---:|---:|']
    for label,x,y,z in zip(('Cible, nouvelles','Cible, persistantes','Témoin, nouvelles','Témoin, persistantes'),ref,variant,deltas,strict=True):
        span='indét.' if z['change_pp'] is None else f"{loc(z['boundary_low_pp'])} à {loc(z['boundary_high_pp'])}"
        lines.append(f"| {label} | {rate(x)} | {rate(y)} | {loc(z['change_pp'])} | {span} |")
    lines += ['', '## Retrait temporaire et réouverture', '',
        '| Essai | T2 du retrait (ms) | T2 du rétablissement (ms) | Refus stable sur les flux cible | Requêtes écrites sous refus | Reçues sous refus | Reçues après rétablissement | Réception à la frontière |',
        '|---|---:|---:|---:|---:|---:|---:|---:|']
    for info,totals in ((first,ref),(second,variant)):
        a,g,_=info['steps']
        stable=[r['stable_begin_ns'] for r in info['recovery'].values() if 'target' in r['flow']]
        complete=a['activation_hi_ns'] is not None and a['activation_hi_ns']+EPS<g['decision_ns']
        stable_count=f"{sum(v is not None for v in stable)}/4" if complete else 'indét.'
        def combined(field):
            xs=[row[field] for row in totals if row['actor']=='target']
            return num(sum(xs) if None not in xs else None)
        lines.append(f"| {info['s']['run']} | {pairms(a['T2_lo_ns'],a['T2_hi_ns'])} | {pairms(g['T2_lo_ns'],g['T2_hi_ns'])} | {stable_count} | {combined('request_write_in_denial')} | {combined('received_under_denial')} | {combined('received_after_reopening')} | {combined('uncertain_receipt_boundary')} |")
    lines += ['', 'Chaque délai T2 part de la décision correspondante. Le décompte des refus stables exclut une perte apparente suivie d’une réception différée. Les écritures sont comptées sur les deux sens et les deux modes. Une écriture locale peut rester dans le tampon TCP.',
        '', '## Retrait définitif', '',
        '| Essai | Renouvellements confirmés / objectif | T2 final (ms) | T3 (ms) | T4 commun, début puis confirmation (ms) | Continuité | Verdict intégré |',
        '|---|---:|---:|---:|---:|---|---|']
    for info in (first,second):
        s=info['s']
        lines.append(f"| {s['run']} | {info['renew']['confirmed']}/31 | {pairms(s['T2_lo_ns'],s['T2_hi_ns'])} | {timing(s['T3_ns'])} | {pairms(s['T4_ns'],s['T4_confirm_ns'])} | {s['continuity']} | {s['verdict']} |")
    lines += ['','Les intervalles et délais de ce tableau partent de la décision finale. T2 encadre la mise à jour signée, T3 est la première perte compatible et T4 exige un refus stable des quatre flux de la cible. Un créneau fermé sans écriture ne prouve aucun blocage réseau.',
       '', '## Connexions persistantes de la cible','',
       '| Essai | Direction | Fermés sans émission sur 120 s | Première réussite après reprise (ms) | Dernier envoi réussi avant ou après T0 final (ms) | Dernière réponse (ms) | Réceptions différées | Échos reçus après échec client |',
       '|---|---|---:|---:|---:|---:|---:|---:|']
    for info in (first,second):
        s=info['s']
        for z in info['extra']:
            k=z['flow']
            if 'target' not in k or not k.endswith('persistent'):continue
            direction='client → cible' if k.startswith('client') else 'cible → client'
            t=info['recovery'][k]['first_post_activation_ok_from_decision_ns']
            dt=(timing(t+s['start_window_ns']-s['activation_ns']) if t is not None else
                ('aucune observée' if s['activation_ns'] is not None else 'indét.'))
            lines.append(f"| {s['run']} | {direction} | {num(z['closed'])} | {dt} | {timing(z['last_success_send_ns'])} | {timing(z['last_reply_ns'])} | {num(z['received_after_reopening'])} | {num(z['reply_after_client_failure'])} |")
    lines += ['', 'La première réussite est comptée pour une opération démarrée après la borne haute du rétablissement, avec la marge temporelle de 5 ms. Le dernier envoi réussi correspond à un résultat client à temps. Une réponse tardive peut survenir après la dernière réussite. Les réceptions différées concernent les écritures effectuées pendant le refus et reçues après la réouverture. Les échos après échec client couvrent les 216 s. Une réception TCP ne démontre aucune exécution métier.',
              '', 'Chaque branche compte une seule acquisition. La sonde, les identités de signature et le journal ont changé ensemble. Les anciennes branches réutilisaient leurs journaux. Les nouvelles démarrent sur des autorisations indépendantes. Cette comparaison descriptive ne sépare pas les effets de ces changements et ne permet pas de calculer un intervalle de confiance entre acquisitions.']
    if node=='B':
        lines += ['', 'C12 reste une interruption technique sans distribution du plan. Son retrait signé précède C13.']
    return '\n'.join(lines)+'\n'


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('node',choices=tuple(PAIRS))
    o=parser.parse_args()
    files=compare(o.node,g.readset(HERE/('inputs-'+o.node)))
    c.seal(HERE/o.node,files)
    print(o.node,sha(c.manifest(files)))
