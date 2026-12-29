"""Rapport complémentaire, depuis les deux phases publiques et le ZIP 2.3."""
from pathlib import Path
import csv,sys,json,collections,statistics,html
from gate import rows,read,sha,PINS,TERMINAL,expect
def table(path,data,names):
    with path.open('x')as file:
        w=csv.DictWriter(file,fieldnames=names,lineterminator='\n')
        w.writeheader();w.writerows(data)
def fr(value):return value.replace('.',',')
def ms(n):return fr(f'{n/1e6:.6f}')
def sec(n):return fr(f'{n/1e9:.3f}')
def median_span(rr):
    if not rr:return '—'
    return ' à '.join(sec(statistics.median(int(r[k])for r in rr))for k in ('lower_ns','upper_ns'))
def svg(file,rows,title,legend):
    h=122+len(rows)*32
    buf=[f'<svg viewBox="0 0 980 {h}" width="980" height="{h}" xmlns="http://www.w3.org/2000/svg" role="img"><title>{html.escape(title)}</title>',
        f'<rect width="980" height="{h}" fill="#f3f6fa"/><g font-family="DejaVu Sans, sans-serif" fill="#122842">',
        f'<text x="20" y="29" font-size="19" font-weight="bold">{title}</text><text x="20" y="53" font-size="13">{legend}</text>']
    for i,(label,n,total,color) in enumerate(rows):
        y=77+32*i
        buf.extend([f'<text x="20" y="{y+14}" font-size="14">{html.escape(label)}</text>',
            f'<rect x="320" y="{y}" width="495" height="17" rx="3" fill="#dbe4ed"/>',
            f'<rect x="320" y="{y}" width="{495*n/total if total else 0:.3f}" height="17" rx="3" fill="{color}"/>',
            f'<text x="835" y="{y+14}" font-size="14">{n} / {total}</text>'])
    file.write_text(''.join(buf)+'</g></svg>\n')
def summarize(root,ref,out):
    out.mkdir()
    d=root/'export/acquisition';inst=root/'export/instrument'
    s=d/'synthese';q=read(s/'summary.json')
    old=read(ref/'checks/complete.json')
    history=rows(ref/'export/coverage.csv')
    ctrl=rows(ref/'export/supplementary.csv')
    expect(len(history)==420 and len(ctrl)==39 and all(t['status'] in TERMINAL for t in ctrl)
           and old['covered']==380 and old['controls_executed']==39 and old['by_experiment']==dict(p1=10,p2=0,p3=160,p4=90,p5=120),'référence historique')
    hist=rows(ref/'synthese/p2/attempts.csv')
    expect([(x['status'],x['p2']) for x in hist]==[('invalid',''),('failed','REACHABILITY_LOSS')],'pilotes historiques')
    kind=[r for r in rows(ref/'export/qualifications.csv') if r['lane']=='kindnet' and r['status'] in TERMINAL]
    expect(len(kind)==14,'qualifications antérieures')
    a=rows(s/'attempts.csv');j=read(d/'journal.json')
    main={int(r['trial']):r for r in a if r['stage']=='main' and r['status']in TERMINAL}
    pilots={int(r['trial']):r for r in a if r['stage']=='pilot' and r['status']in TERMINAL}
    qualified=sum(1 for t,r in pilots.items()if r['status']=='ok' and r['p2']==('CONTROL_OK' if t==4 else 'POLICY_BLOCK_OBSERVED'))
    expect((qualified==2)==q['available'] and len(main)==q['main']['completed'] and (not main or q['available']),'admission')
    index={r['id']:r for r in j['attempts']};plan=read(root/'phase/acquisition/protocol.yaml')['p2']
    merged=[]
    for r in history:
        unit=dict(id=r['trial'],serie=r['exp'],phase='historique',version=r['version'],protocole=r['protocol'],
                issue=r['outcome'],tentative=r['attempt'],bloc=r['block'],placement=r['placement'],bras=r['arm'])
        if r['exp']=='p2':
            n=int(r['lane_position'])
            slot=plan[n-1]
            expect(r['outcome']=='unrun' and slot['trial']==n and slot['id']==r['trial'] and slot['arm']==r['arm'] and
                slot['placement']==r['placement'] and slot['block']==int(r['block']),'matrice inter-version')
            u=main.get(n,{})
            unit.update(phase='acquisition',version='2.4-kind',protocole=PINS['acquisition'],issue=u.get('status','unrun'),
                tentative=u.get('id',''))
        else:expect(r['outcome'] in TERMINAL,'unité antérieure perdue')
        merged.append(unit)
    expect(len(set(x['id']for x in merged))==420,'doublon')
    missing=[x for x in merged if x['issue']=='unrun']
    expect(len(missing)==40-len(main),'lacunes')
    for f,items in [('coverage',merged),('missing',missing)]:table(out/(f+'.csv'),items,list(merged[0]))
    attempts=[dict(r,attempt_sha256=index[r['id']]['attempt_sha256'],protocol=index[r['id']]['protocol']) for r in a]
    table(out/'attempts.csv',attempts,list((a or rows(inst/'synthese/attempts.csv'))[0])+['attempt_sha256','protocol'])
    sessions=read(d/'sessions.json')
    pre=read(inst/'sessions.json')[0]
    x=rows(inst/'synthese/attempts.csv')[0]
    controls=read(inst/'control.json')
    strata=[r for r in rows(s/'strata.csv') if r['stage']=='main']
    timeline=rows(s/'timeline.csv');flows=rows(s/'flows.csv')
    times=[r for r in timeline if r['stage']=='main'and r['arm']=='quarantine']
    reasons=collections.Counter(r['p2'] or r['status'] for r in a if r['stage']=='main')
    n=len(main)
    counts=collections.Counter(r['status'] for r in a if r['stage']=='main')
    checks=int(qualified)+14
    acquired=n==40 and qualified==2 and j['pending']==0 and len(missing)==0
    closure=(root/'checks/closure-p2.json').is_file()
    if closure:
        c=read(root/'checks/closure-p2.json')
        expect(acquired and all(c[k] is True for k in ('control_uid_match','kind_removed','backup_verified','credential_file_remaining_is_false')) and
               c['remaining_assessments']==c['campaign_namespaces']==0 and c['volumes_remaining']==[]
               and c['journal']==j['digest'] and c['protocol']==PINS['acquisition'] and c['backup_files']>0,'clôture')
    coverage=dict(historical=380,added_p2=n,global_documented=380+n,expected=420,extras=39,qualifications=checks,pilots_qualified=qualified,
        pending=j['pending'],missing=[i['id']for i in missing],counts=dict(counts),outcomes=dict(reasons),acquisition_complete=acquired,
        closure_verified=closure,complete=acquired and closure)
    (out/'completion.json').write_text(json.dumps(coverage,indent=2)+'\n')
    txt=[]
    text=txt.append
    text('# TRG sur kind · Résultats complémentaires P2')
    state='acquisition complète' if acquired else 'acquisition partielle'
    text(f"**{state.capitalize()} · {n}/40 unités P2, {qualified}/2 pilotes qualifiés, {380+n}/420 unités principales.** "
            f"Les 39 contrôles antérieurs restent séparés. Les qualifications atteignent {checks}/16. Tentatives ouvertes au dernier contrôle — {j['pending']}.")
    text('La cible a été retirée après relecture et sauvegarde.' if closure else 'La cible reste conservée. Aucune clôture P2 n’est certifiée dans ce lot.')
    text('[Validation](../VALIDATION.md) · [Contrats](../CONTRATS.md) · [Rejeu](../REJEU.md) · [Unités manquantes](missing.csv) · [Registre](attempts.csv)')
    text('## Deux protocoles et trois populations distinctes')
    text('En 2.3, P1 compte 10/10, P3 160/160, P4 90/90, P5 120/120 et P2 0/40. Le pilote 01 conserve sa première tentative invalide puis son verdict défavorable `REACHABILITY_LOSS`. Les 408 rejets de la fenêtre n’identifient pas la règle. Le pilote 04 n’avait pas démarré. [Diagnostic et schémas](../historique/DIAGNOSTIC.md).')
    text('La matrice, son ordre, la graine et les mécanismes de révocation et de quarantaine sont identiques. Seules les 40 cellules P2 initialement vides peuvent recevoir des observations 2.4. Un verdict défavorable ou censuré compte dans la couverture. Les tentatives invalides, les pilotes et les contrôles ne la font pas progresser. Ce cumul d’unités hétérogènes mesure uniquement l’avancement. [Matrice et versions](coverage.csv).')
    text(f"Le contrôle instrumental indépendant donne {x['p2']}, via la chaîne indirecte, avec {x['denials']} sondes reliées et cinq événements distincts pour la série de décision. Les quatre flux ont récupéré. Les {len(controls['checks'])} contrôles se décomposent en cinq constats en direct, trois rapprochements négatifs de pièces réelles et treize altérations en mémoire. Aucun n’est compté dans le plan. [Preuves du contrôle](../export/instrument/control.json).")
    text('## Horloges et pilotes de la nouvelle phase')
    text('D5, OFF et D6 ont respectivement donné 11,482438, 0,069922 et 0,078216 ms. La préqualification s02 de 2.3 donnait 0,033614 ms. Chaque admission 2.4 se fonde sur 481 lectures à 250 ms, pendant 120 s. Le plafond de 5 ms s’applique aussi aux sondes de chaque essai.')
    text('| Session | Amplitude (ms) | Admission | Sortie de la commande |\n|---|---:|---|---:|\n'+'\n'.join(f"| {k} | {ms(v['span_ns'])} | {'oui' if v['accepted'] else 'non'} | {v['rc']} |"for k,v in [('Contrôle',pre)]+[(f'Acquisition {i}',e)for i,e in enumerate(sessions,1)]))
    pilot=[]
    for t,name in [(1,'Quarantaine inter-nœuds'),(4,'Témoin intra-nœud')]:
        r=pilots.get(t)
        pilot.append(f"| {t:02} | {name} | "+(f"{r['status']} · {r['p2']} | {ms(int(r['clock_span_ns']))} | {r['attribution_mode']} |" if r else 'Non lancé | — | — |'))
    text('| Pilote | Scénario | Verdict | Horloge (ms) | Attribution |\n|---|---|---|---:|---|\n'+'\n'.join(pilot))
    import pilotes
    text(pilotes.summarize(root,out))
    text('## Essais principaux')
    text('Les colonnes d’issue comptent les unités terminales. Les invalidités comptent des tentatives. Chaque dénominateur d’attribution et de récupération comprend toutes les quarantaines documentées du placement. Les témoins sans révocation sont évalués séparément.')
    body=[];graph=[]
    for r in strata:
        pl='Inter-nœuds' if r['placement']=='inter' else 'Intra-nœud'
        quarantine=r['arm']=='quarantine'
        arm='Quarantaine' if quarantine else 'Témoin'
        den=r['quarantines']
        body.append(f"| {pl} | {arm} | {r['completed']}/{r['planned']} | {r['ok']} | {r['failed']} | {r['censored']} | {r['invalid']} | {r['retries']} | "+
                (f"{r['direct']}/{den} | {r['indirect_attributed']}/{den} | {r['recovered']}/{den} |"if quarantine and int(den) else '— | — | — |'))
        graph.append((pl+' · '+arm.lower(),int(r['completed']),int(r['planned']),'#006c66' if quarantine else '#355697'))
    text('| Placement | Bras | Couverts | ok | failed | Censurés | Invalides | Reprises | Directe | Indirecte | Restauration |\n|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n'+'\n'.join(body))
    svg(out/'couverture.svg',graph,'Plan principal P2','Unités documentées sur unités inscrites. Les pilotes sont exclus.')
    text('![Couverture du plan](couverture.svg)')
    quarantine=[r for r in main.values()if r['arm']=='quarantine'];witness=[r for r in main.values() if r['arm']=='control']
    def sumcol(k):return sum(int(r[k]) for r in strata)
    if not n:
        text('Aucun essai principal n’a démarré. Les taux d’efficacité, les délais par placement et les intervalles statistiques sont inestimables. Les tirets signalent une absence de dénominateur. [Tableaux par bras](../export/acquisition/synthese/P2.md).')
    else:
        text(f"Les {len(quarantine)} quarantaines comprennent {sumcol('with_stable_loss')-sum(int(r['with_stable_loss'])for r in strata if r['arm']=='control')} pertes stables et {sumcol('indeterminate')} attributions indéterminées. Sur {len(witness)} témoins, {sumcol('control_ok')} satisfont le contrat de transmission. Chaque tentative classée reste consultable dans les [tableaux par bras](../export/acquisition/synthese/P2.md).")
        data=[]
        for k,label in [('creation','Création API'),('first_loss','Première perte de joignabilité'),('first_attributed_failure','Première perte attribuable'),('attribution','Cinquième perte attribuable')]:
            v=[r for r in times if r['checkpoint']==k]
            data.append(f'| {label} | {len(v)}/{len(quarantine)} | {median_span(v)} |')
        text('| Depuis la révocation | Observés | Médiane des bornes (s) |\n|---|---:|---:|\n'+'\n'.join(data))
        text('Ces bornes mesurent l’incertitude temporelle. Elles ne constituent pas des intervalles de confiance. Elles portent sur les seuls délais observables. Les paquets et les sondes d’une même unité ne sont pas des répétitions indépendantes. [Chronologies](../export/acquisition/synthese/timeline.csv) · [Événements attribués](../export/acquisition/synthese/links.csv) · [Quatre flux](../export/acquisition/synthese/flows.csv).')
    text('## Portée de la preuve')
    text('Le nom de Pod est optionnel dans les identifiants externes de cette version. Le propriétaire du CiliumEndpoint, son attachement CNI et l’état local de l’agent relient le Pod à la politique appliquée. Les deux entrées de même provenance représentent les deux sens de la politique. L’UID d’origine provient du dépôt de règles lorsque Hubble ne le fournit pas. Les échantillons adjacents doivent encadrer le paquet avec des révisions compatibles et sans autre règle applicable.')
    text('La première perte peut précéder la première preuve admissible. L’intervalle entre deux relevés ne date pas exactement le basculement du datapath. Une restauration seule ne prouve pas l’origine d’une perte. La portée expérimentale reste limitée à kind sur un hôte WSL2 et à cette configuration de Cilium et Hubble.')
    (out/'rapport.md').write_text('\n\n'.join(txt)+'\n')
    return coverage


def report(out):
    txt=(out/'rapport.md').read_text().replace('](../','](')
    for k in ('coverage.csv','missing.csv','attempts.csv','couverture.svg','chronologies.svg','veilles.csv'):
        txt=txt.replace(']('+k+')','](bilan/'+k+')')
    return txt
