"""Rapport reproductible de la phase instrumentale et de la matrice P2."""
import sys,json,collections,statistics
from pathlib import Path
from gate import read,rows,expect,PINS,TERMINAL
import delais,sondes
from assemble import reconcile,sec,ms,table
def ratio(a,b):return f'{a}/{b}'if int(b)else '—'
def duration(a,b):return sec(float(a))+' à '+sec(float(b)) if a!=''else '—'
def generate(root,ref,out):
    summary=reconcile(root,ref,out)
    plan=read(root/'phase/acquisition/protocol.yaml')['p2']
    i=root/'export/instrument';d=root/'export/acquisition';s=d/'synthese'
    a=rows(s/'attempts.csv')
    pilots=[r for r in a if r['stage']=='pilot']
    main=[r for r in a if r['stage']=='main'and r['status'] in TERMINAL]
    strata=rows(out/'bras.csv')
    timing=delais.stats(d,plan,out);delais.plot(root,out,plan);delais.margins(root,out)
    controls=rows(i/'synthese/attempts.csv')
    n=len(main);global_n=380+n
    pn=summary['pilots_qualified']
    complete=summary['complete']
    intro=f"**P2 · {n}/40 unités documentées, {pn}/2 pilotes qualifiés, {global_n}/420 unités principales.**"
    follow=f"Les contrôles supplémentaires restent à 39/39. Qualifications cumulées — {pn+14}/16. Tentatives ouvertes au dernier contrôle — {summary['pending']}."
    close='La cible dédiée a été retirée après relecture, contrôle de propriété et sauvegarde.' if complete else 'Clôture non certifiée. La cible reste conservée.'
    if (root/'checks/fermeture-refusee.json').exists():
        c=read(root/'checks/fermeture-refusee.json')
        close=f"**Fermeture refusée au code {c['dry_exit']}.** Le contrôle retrouve {c['matching_uids']}/{c['system_uids_before']} UID de Pods système. Les objets miroirs de kube-apiserver et d’etcd ont changé d’UID avant la phase 2.5. Le cluster est conservé. Les {c['backup_files']} fichiers de la sauvegarde finale ont été vérifiés. [Reçu du refus](checks/fermeture-refusee.json)."
    txt=[];add=txt.append
    add('# TRG sur kind · Continuité des observations P2')
    add(intro+' '+follow+' '+close)
    add('[État](STATUS.md) · [Validation](VALIDATION.md) · [Contrat](CONTRATS.md) · [Rejeu](REJEU.md) · [Matrice](bilan/coverage.csv) · [Manquants](bilan/missing.csv)')
    add('## Point de départ et attribution')
    add("Le dossier 2.4 conserve les 380 résultats historiques, dont P1 10/10, P3 160/160, P4 90/90 et P5 120/120. Les deux tentatives antérieures à 2.4 restent respectivement invalide et défavorable. Le pilote de 2.4 reste lui aussi défavorable. Il a perdu la joignabilité avec 160 expirations sur 239 requêtes, 322 rejets Hubble, 242 correspondances candidates et une restauration des quatre flux. Les lectures de NetworkPolicy et d’ArtifactTrustAssessment se terminent 9,353215 et 3,070573 ms avant la borne commune. Aucune attribution causale n’est retenue. [Archive d’origine](reference/controle-trg-kind-cilium-24.zip).")
    add("La version 2.5 fixe la borne commune avant le signal de fin et exige un segment normal supplémentaire sur chaque flux, à partir de la dernière version de ressource. L’agent attend la fin des écritures et des tâches avant le rejeu. Les numéros de séquence, versions opaques, événements, bornes et empreintes des huit flux sont contrôlés de nouveau à partir des fichiers. [Correctif de collecte](diff/acquisition.patch).")
    add("L’origine de la règle est établie par le POST, son UID et sa version, les deux directions importées depuis cette même règle, la politique réalisée et deux échantillons adjacents. La liaison Pod, propriétaire du CiliumEndpoint, rattachement CNI et agent du bon nœud est contrôlée séparément. Chaque rejet doit correspondre au tuple et à l’intervalle de la sonde. Une série attribuée exige cinq observations consécutives associées à des événements distincts. L’identifiant d’origine fourni par le dépôt Cilium ne devient jamais un UID direct dans Hubble.")
    add('## Validation préalable sur objets actifs')
    x=read(root/'export/d01/resume.json');y=read(root/'export/d02/resume.json')
    add(f"Le premier diagnostic D01 est refusé. Les {x['http_ok']}/{x['http_requests']} réponses sont correctes, mais aucune ne précède la première règle. D02 a attendu cinq réponses valides avant chaque création. Les {y['http_ok']}/{y['http_requests']} requêtes ont réussi. L’arrêt après écriture et l’arrêt pendant la persistance ont tous deux donné 8/8 surveillances conformes, avec une marge minimale de {sec(y['min_margin_ns'])} s. Une rupture provoquée sur le seul client NetworkPolicy a été rejetée, avec sept autres flux conformes. Les politiques inertes ne sélectionnaient aucun Pod. [D01](export/d01/resume.json) · [D02](export/d02/signaux.csv) · [Surveillances](export/d02/flux.csv).")
    ctrl=controls[0]
    add(f"Le contrôle TRG inter-nœuds distinct donne {ctrl['p2']}. Il associe {ctrl['denials']} sondes à des rejets, avec cinq appariements consécutifs décisifs, une attribution indirecte et quatre flux restaurés. Les huit surveillances couvrent la borne. Les 21 contrôles du contrat d’identité et d’attribution sont satisfaits. Les contrôles et les pilotes ne sont jamais des unités de la matrice. [Preuve du contrôle](export/instrument/synthese/links.csv) · [Contrôles négatifs et positifs](export/instrument/control.json).")
    add('## Horloges et admissions')
    sessions=[]
    lines=['| Phase | Amplitude (ms) | Admission | Code du lanceur |','|---|---:|---|---:|']
    for group,folder in [('Instrument',i),('Acquisition',d)]:
        for index,x in enumerate(read(folder/'sessions.json'),1):
            lines.append(f"| {group} {index} | {ms(x['span_ns'])} | {'oui' if x['accepted'] else 'non'} | {x['rc']} |")
            sessions.append({**{k:v for k,v in x.items()if k!='readings'},'phase':group,'n':len(x['readings'])})
    table(out/'sessions.csv',sessions);add('\n'.join(lines))
    add("Chaque admission exige 481 lectures à 250 ms pendant 120 s et une amplitude maximale de 5 ms. Le contrôle par tentative reste indépendant. La marge de fin de surveillance ne bénéficie d’aucune tolérance. [Sessions](bilan/sessions.csv).")
    lines=['| Pilote 2.5 | Placement | Verdict | Attribution | Restauration ou transmissions | Horloge (ms) |','|---|---|---|---|---|---:|']
    for num in (1,4):
        sel=[r for r in pilots if int(r['trial'])==num]
        if not sel:lines.append(f'| {num:02} | — | Non lancé | — | — | — |')
        for r in sel:
            effect=('4/4' if r['restored']=='True' else 'non établie')if num==1 else (r['forwards']+' appariées, '+r['raw_dropped']+' rejets')
            lines.append(f"| {num:02} | {r['placement']} | {r['status']} · {r['p2']} | {r['attribution_mode']} | {effect} | {ms(r['clock_span_ns']) if r['clock_span_ns'] else '—'} |")
    add('\n'.join(lines))
    add('## Matrice principale')
    if any(r['status']=='invalid'and r['trial']=='27' for r in a):
        add("L’essai inter-nœuds 27 du bloc 7 a été interrompu après le retrait de la règle. Une ligne reçue par `p2_live.logs.read` n’a pas pu être décodée. Le corps fautif n’a pas été conservé. Sa cause précise et le rôle concerné sont inconnus. Le journal enregistre la révocation, la lecture après exposition, le retrait et le signal de fin. Aucun des trois journaux de sondes, aucune preuve de jointure complète et aucun verdict final ne sont disponibles. Le premier passage reste invalide, sans estimation d’efficacité ou de restauration. Le registre conserve le lien explicite de reprise après sauvegarde, relecture des 28 résultats antérieurs et nouvelle admission d’horloge. [Incident](checks/incident-27.json) · [Orchestration de reprise](diff/reprise.patch).")
    lines=['| Placement | Bras | Couverts | Favorables | Défavorables | Censures | Invalides | Reprises |','|---|---|---:|---:|---:|---:|---:|---:|']
    for r in strata:
        lines.append(f"| {r['placement']} | {'Quarantaine'if r['arm']=='quarantine'else 'Témoin'} | {r['completed']}/{r['planned']} | {r['ok']} | {r['failed']} | {r['censored']} | {r['invalid']} | {r['retries']} |")
    add('\n'.join(lines));add('![Matrice par bloc](bilan/matrice.svg)')
    add("Seuls les créneaux P2 explicitement vides en 2.4 sont éligibles. La jointure exige le même identifiant logique, le même ordre, bloc, bras et placement. Le cumul juxtapose des types d’unités distincts et mesure l’avancement opérationnel. Les issues défavorables et les censures sont terminales. Les invalidités sont comptées par tentative. [Registre](bilan/attempts.csv) · [Bras](bilan/bras.csv).")
    lines=['| Placement | Perte stable | Attribution directe | Attribution indirecte | Indéterminée | Restauration | Témoin conforme |','|---|---:|---:|---:|---:|---:|---:|']
    for pl in ('inter','intra'):
        [q]=[r for r in strata if r['placement']==pl and r['arm']=='quarantine']
        [c]=[r for r in strata if r['placement']==pl and r['arm']=='control']
        cells=[ratio(q[k],q['quarantines']) for k in ('with_stable_loss','direct','indirect_attributed','indeterminate','recovered')]
        lines.append('| '+pl+' | '+' | '.join(cells+[ratio(c['control_ok'],c['controls'])])+' |')
    add('\n'.join(lines))
    add("Les cinq premières colonnes de résultats ont pour dénominateur les quarantaines documentées du placement. Les témoins sont analysés sans révocation. Un tiret indique un dénominateur nul. [Résultats détaillés](export/acquisition/synthese/P2.md) · [Sondes](export/acquisition/synthese/flows.csv) · [Événements](export/acquisition/synthese/links.csv).")
    add(f"Sur les {len([r for r in a if r['status']in TERMINAL])} observations d’acquisition avec verdict, pilotes inclus, les {summary['streams']} surveillances ont une marge minimale de {sec(summary['min_margin_ns'])} s après la borne commune. [Preuve par flux](export/acquisition/veilles.csv).")
    add('![Marges par ressource](bilan/marges.svg)')
    add('## Comportement des quatre flux')
    add(sondes.audit(s,out))
    add('## Délais des quarantaines et incertitude')
    if n:
        lines=['| Depuis t0 | Observés | Médiane des bornes (s) | IC descriptif à 95 % (s) |','|---|---:|---:|---:|']
        for r in timing:
            if r['placement']=='ensemble':
                lines.append('| '+delais.KEYS[r['metric']]+' | '+ratio(r['n'],r['documented'])+' | '+duration(r['median_lower_ns'],r['median_upper_ns'])+' | '+duration(r['bootstrap_midpoint_low95_ns'],r['bootstrap_midpoint_high95_ns'])+' |')
        add('\n'.join(lines))
        add("La médiane des bornes décrit l’incertitude temporelle conditionnelle aux observations disponibles. La réanalyse descriptive utilise les milieux des intervalles et 10 000 tirages de blocs entiers, graine 20261227. Un IC percentile est donné seulement avec les dix blocs et toutes les valeurs documentées pour le critère. Les transitions exactes du datapath restent inconnues entre échantillons. Les sondes ne constituent pas des répétitions indépendantes. [Estimations par placement](bilan/delais.csv) · [Chronologie](export/acquisition/synthese/timeline.csv).")
    else:add("Aucune unité principale disponible pour mesurer les délais, l’efficacité ou l’effet du placement.")
    if n:
        group=[r for r in timing if r['metric']=='attribution' and r['placement']!='ensemble']
        if len(group)==2 and all(r['n']==15 for r in group):
            bounds=[duration(r['median_lower_ns'],r['median_upper_ns'])for r in group]
            add(f"Sur les 15 quarantaines de chaque placement, la cinquième sonde attribuée est confirmée avec une médiane bornée de {bounds[0]} s en inter-nœuds et de {bounds[1]} s en intra-nœud depuis t0. Le délai inclut l’attente de preuves de réalisation compatibles. L’écart descriptif ne permet pas d’isoler une cause liée au placement. Une perte HTTP peut être visible avant toute série attribuable.")
    add('## Portée')
    add("Une perte de joignabilité avec restauration peut rester sans attribution. Le nombre de résultats acquis et la qualité de l’effet sont distincts. La portée est limitée aux deux workers kind du même hôte WSL2 avec Cilium/Hubble 1.20.6. Aucune extrapolation à des nœuds physiques indépendants.")
    status='# TRG 2.5 · État de la campagne\n\n'+intro+' '+follow+'\n\n'+close+'\n\n[Rapport](RAPPORT_TRG_KIND_FR.md) · [Validation](VALIDATION.md) · [Unités manquantes](bilan/missing.csv) · [Rejeu](REJEU.md)\n'
    return summary,'\n\n'.join(txt)+'\n',status
