"""Rapports du lot sur kind. Relecture hors ligne, sans déduire d’effet des tests logiciels."""
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sys

VALID={'ok','failed','censored'}
ARMS={'quarantine':'Quarantaine','control':'Témoin'}
PLACEMENTS={'inter':'Inter-nœuds','intra':'Intra-nœud'}
FLOWS=('target','witness','target_health','witness_health')
BASE='2f239276748d923e57ef755fed6516fc9de9fd42'
P14_BASE='34f4612514f94c719c802485ce6d4d641a3187fc'

def require(ok,why):
    if not ok:
        raise ValueError(why)

def load(p):
    return json.loads(p.read_bytes())

def lines(p):
    return [json.loads(v) for v in p.read_bytes().splitlines()]

def rows(p):
    with p.open(encoding='utf-8-sig',newline='') as f:
        rd=csv.DictReader(f)
        data=list(rd)
        require(rd.fieldnames and len(rd.fieldnames)==len(set(rd.fieldnames))
                and all(None not in x and None not in x.values() for x in data),'CSV incomplet')
        return data

def fr(x,n):
    return f'{float(x):.{n}f}'.replace('.',',')

def numbers(seq):
    return ', '.join(f'{int(x):02}' for x in seq) or 'aucune'

def sessions(d):
    root=d/'synthese/prequalification'
    source=root/'sessions.json'
    if not source.exists():
        require(not (root/'sessions.csv').exists(),'Synthèse des sessions absente')
        old=root/'controle.json'
        if old.exists():
            historical=load(old)
            return [dict(historical,id='historique',graph='horloge.svg',entered_collect=False)],None
        return [],None
    doc=load(source)
    table=rows(root/'sessions.csv')
    records=doc['sessions']
    require(len(records)==len(table)>=2,'Effectif des sessions de préqualification discordant')
    unavailable=doc['new_session_unavailable']
    if len(records)==2:
        require(isinstance(unavailable,str) and re.fullmatch(r'[a-z0-9_-]{1,64}',unavailable),
                'Absence de nouvelle préqualification non motivée')
    else:
        require(unavailable is None,'Nouvelle préqualification déclarée indisponible')
    for index,(r,t) in enumerate(zip(records,table)):
        require(r['id']==t['id']==('historique' if index==0 else f's{index:02}'),'Identifiant de préqualification')
        require(r['graph']==t['graph']==('horloge.svg' if r['id']=='historique' else r['id']+'/horloge.svg'),
                'Graphe de préqualification')
        for k in ('count','threshold_ns','max_offset_span_ns','shell_exit'):
            require(isinstance(r[k],int) and str(r[k])==t[k],'Résultat de préqualification discordant')
        for k in ('passed','entered_collect'):
            require(type(r[k]) is bool and t[k].lower() in (str(r[k]).lower(),str(int(r[k]))),
                    'État de préqualification discordant')
        require(not r['entered_collect'] or r['passed'],'Collecte après refus de préqualification')
        require(r['entered_collect'] or r['shell_exit']!=0,'Sortie nulle sans appel à la collecte')
        for k in ('start','end'):
            if k in r:
                require(r[k]==t[k] and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(?:Z|[+-][0-9:]+)',r[k]),
                        'Date de préqualification incohérente')
        require(r['count']==481 and r['threshold_ns']==5_000_000 and r['max_offset_span_ns']>=0
                and r['passed']==(r['max_offset_span_ns']<=r['threshold_ns']),'Règle de préqualification discordante')
        if index<2:
            require(not r['passed'] and r['shell_exit']==75,'Refus de préqualification 2.2 absent')
    return records,unavailable

def network(d):
    """Les registres et le rejeu sont reliés sans exposer de clé de tentative privée."""
    s=d/'synthese'
    q=load(s/'p2/summary.json')
    slots=lines(d/'export/p2/plan.jsonl')
    plan={x['trial']:x for x in slots}
    require(len(plan)==len(slots)==q['main']['planned'] and list(plan)==list(range(1,1+len(slots))),
            'Plan P2 incomplet')
    require(all(x['arm'] in ARMS and x['placement'] in PLACEMENTS for x in slots),'Bras ou placement inconnu')
    pilots=[r for r in rows(d/'export/qualifications.csv') if r['lane']=='p2']
    wanted={'pilot':[int(x['trial'].rsplit('-',1)[1]) for x in pilots],'main':list(plan)}
    attempts=rows(s/'p2/attempts.csv')
    links=rows(s/'concordance/p2-liaisons.csv')
    proofs=lines(s/'p2/proofs.jsonl')
    require(len(attempts)==len(proofs)==len(links)==q['private_matches'],'Registres P2 incomplets')
    latest={}
    done={'pilot':{},'main':{}}
    seen=set()
    attempts_seen=set()
    for r,l,p in zip(attempts,links,proofs):
        stage,n=r['stage'],int(r['trial'])
        key=stage,n
        require(stage in wanted and n in wanted[stage] and n not in done[stage],
                'Tentative hors plan ou doublon P2')
        require(r['id']==l['alias']==p['id'] and r['id'] not in seen and
                l['stage']==p['stage']==stage and l['trial']==f'p2-plan-{n:02}' and p['trial']==n and
                l['verdict']==p['status']==r['status'] and r['status'] in VALID|{'invalid'} and
                r['private_match']=='True' and p['private_match'] is True,'Liaison de verdict P2')
        seen.add(r['id'])
        require(all(r[k]==p[k]==plan[n][k] for k in ('placement','arm')),'Identité P2')
        require(l['attempt'] and l['attempt'] not in attempts_seen and l['retry_of']==latest.get(key,''),'Filiation P2')
        attempts_seen.add(l['attempt'])
        if stage=='pilot':
            require(n==wanted['pilot'][0] or done['pilot'].get(wanted['pilot'][0],{}).get('status')=='ok',
                    'Ordre de qualification P2 discordant')
        else:
            require(all(done['pilot'].get(i,{}).get('status')=='ok' for i in wanted['pilot']),
                    'Essai principal avant qualification')
            require(n==len(done['main'])+1,'Ordre du plan principal P2 discordant')
        r['retry']=bool(l['retry_of'])
        latest[key]=l['attempt']
        r['trial']=n
        r['proof']=p
        if r['status']=='invalid':
            require(not p.get('attribution') and not p.get('recovery'),'Tentative invalide avec preuve scientifique')
            continue
        require(r['clock_valid']=='True' and p['t0'] is not None,'Temps non vérifié')
        require(r['p2']==p['p2'] and r['causal']==p['causal'],'Verdict réseau discordant')
        r['complete_window']=all(p['window'][f]['coverage'] for f in FLOWS)
        r['confirmed']=p['causal']=='confirmed'
        r['removed']=p['removal_ns'] is not None
        recovery=p['recovery']
        require((not recovery and not r['removed']) or (r['removed'] and set(recovery or {})==set(FLOWS)),
                'Retrait et sondes de restauration discordants')
        for z in (recovery or {}).values():
            if z is not None:
                require(len(z['probes'])==len(set(z['probes']))==5 and len(z['elapsed_ns'])==2
                        and 0<=z['elapsed_ns'][0]<=z['elapsed_ns'][1]<=15_000_000_000,
                        'Série de restauration non probante')
        r['recovered']=bool(recovery and all(recovery.values()))
        require((r['restored']=='True')==r['recovered'],'Restauration P2 discordante')
        require(r['confirmed']==(r['arm']=='quarantine' and r['p2']=='POLICY_BLOCK_OBSERVED'
                and bool(p['attribution']) and len(p['attribution']['pairs'])==5),'Attribution P2 discordante')
        if r['confirmed']:
            pairs=p['attribution']['pairs']
            require(r['complete_window'] and len({z['event'] for z in pairs})==len({z['probe'] for z in pairs})==5,
                    'Verdicts ou sondes de blocage réutilisés')
        require(r['status']!='ok' or (r['confirmed'] and r['recovered'] if r['arm']=='quarantine'
                else r['causal']=='control' and r['p2']=='CONTROL_OK'),'Succès P2 sans preuve')
        done[stage][n]=r
    for stage,required in wanted.items():
        finished=done[stage]
        start=[x for x in attempts if x['stage']==stage]
        require(len(required)==len(set(required))==q[stage]['planned'] and
                q[stage]['completed']==len(finished) and q[stage]['attempts']==len(start)
                and q[stage]['counts']==Counter(r['status'] for r in start) and
                q[stage]['arms']==Counter(r['arm'] for r in finished.values()) and
                q[stage]['remaining']==[i for i in required if i not in finished] and
                q[stage]['confirmed']==sum(x['confirmed'] for x in finished.values()),
                'Dénominateurs P2 discordants')
    require(q['available']==all(done['pilot'].get(i,{}).get('status')=='ok' for i in wanted['pilot']),
            'Disponibilité des pilotes discordante')
    for z,i in zip(pilots,wanted['pilot']):
        require(z['status']==done['pilot'].get(i,{}).get('status','unrun'),'Qualification P2 discordante')
    planned=[r for r in rows(d/'export/coverage.csv') if r['exp']=='p2']
    require(len(planned)==len(slots),'Matrice P2 incomplète')
    for c,slot in zip(planned,slots):
        i=slot['trial']
        require(c['trial']==f'p2-plan-{i:02}' and all(c[k]==slot[k] for k in ('arm','placement'))
                and c['outcome']==done['main'].get(i,{}).get('status','unrun'),'Couverture P2 discordante')
    return dict(plan=plan,wanted=wanted,done=done,attempts=attempts,summary=q)

def phase(net,records,full,closed,pending=0,unavailable=None):
    """Décrire séparément le dernier contrôle et le niveau de collecte atteint."""
    q=net['summary']
    if closed:
        require(full and not pending and q['main']['completed']==q['main']['planned'] and q['available'],
                'Clôture annoncée sans collecte complète')
        return 'Fermeture vérifiée'
    if full:
        require(not pending and q['main']['completed']==q['main']['planned'] and q['available'],
                'Campagne complète sans l’ensemble des essais')
        return 'Collecte terminée, fermeture non attestée'
    if q['main']['completed'] or q['main']['attempts']:
        return 'Collecte partielle' if q['main']['remaining'] else 'Plan P2 couvert, vérification globale incomplète'
    if q['available']:
        return 'Pilotes qualifiés, collecte principale en attente'
    if any(v['status']!='ok' for v in net['done']['pilot'].values()):
        return 'Qualification des pilotes non acquise'
    if q['pilot']['completed'] or any(x['retry'] for x in net['attempts']) or pending:
        return 'Qualification des pilotes en cours'
    if len(records)>2:
        if not records[-1]['passed']:
            return 'Préqualification refusée'
        if records[-1]['entered_collect']:
            return 'Collecteur appelé, pilote à vérifier'
        return 'Préqualification satisfaite, collecte en attente'
    if unavailable:
        return 'Reprise non engagée'
    return 'Avant reprise'

def describe(net):
    plan=net['plan']
    q=net['summary']
    attempts=net['attempts']
    done=net['done']['main']
    pil=net['done']['pilot']
    main=list(done.values())
    treated=[r for r in main if r['arm']=='quarantine']
    controls=[r for r in main if r['arm']=='control']
    confirmed=[r for r in treated if r['confirmed']]
    ok_controls=sum(x['status']=='ok' for x in controls)
    losses=sum(bool(r['proof']['loss_confirmation']) for r in treated)
    restored=sum(r['recovered'] for r in treated)
    removed=sum(r['removed'] for r in treated)
    complete=sum(r['complete_window'] for r in main)
    def evidence(label,num,den):
        return f'{label} {num}/{den}' if den else 'Aucun témoin principal observé'
    def group_line(placement,arm):
        belongs=lambda x:x['placement']==placement and x['arm']==arm
        total=sum(belongs(x) for x in plan.values())
        cells=[r for r in main if belongs(r)]
        observed=[r for r in attempts if r['stage']=='main' and belongs(r)]
        cases=Counter(r['status'] for r in observed)
        n=len(cells)
        attrib=sum(r['confirmed'] for r in cells) if arm=='quarantine' else 's.o.'
        recovery=sum(r['recovered'] for r in cells) if arm=='quarantine' else 's.o.'
        return (f"| {PLACEMENTS[placement]} | {ARMS[arm]} | {n}/{total} | {total-n} | "
                f"{cases['ok']} | {cases['failed']} | {cases['censored']} | {cases['invalid']} | "
                f"{sum(x['retry'] for x in observed)} | {sum(r['complete_window'] for r in cells)} | "
                f"{attrib} | {recovery} |")
    table=['| Placement | Bras | Couverts | Manquants | ok | failed | Censurés | Invalides | Reprises | 4 flux complets | Blocage attribué | Restauration |',
           '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    table.extend(group_line(pl,arm) for pl in PLACEMENTS for arm in ARMS)
    table+=['','Les pilotes restent hors de ce tableau. Les verdicts ok, failed et censurés comptent une seule fois par unité. Les invalidités et les reprises comptent des tentatives. La restauration concerne le bras quarantaine.']
    details=[]
    for i in net['wanted']['pilot']:
        tries=[r for r in attempts if r['stage']=='pilot' and r['trial']==i]
        result=pil.get(i)
        label=result['status'] if result else 'invalide' if tries else 'non tenté'
        if result and result['arm']=='quarantine':
            label+=' · '+('blocage attribué' if result['confirmed'] else 'sans attribution')
            label+=' · '+('restauration prouvée' if result['recovered'] else 'restauration non prouvée')
        details.append(f"Pilote {i:02} ({ARMS[plan[i]['arm']].lower()}, {PLACEMENTS[plan[i]['placement']].lower()}) — {label}, tentatives {len(tries)}, reprises {sum(x['retry'] for x in tries)}.")
    invalid=[r for r in attempts if r['status']=='invalid']
    first=attempts[0] if attempts else None
    if first and first['stage']=='pilot' and first['status']=='invalid' and first['proof']['t0'] is None:
        p=first['proof']
        counts=p.get('probes')
        if counts and p.get('source'):
            target=counts['target_health']['counts'].get('OK',0)
            witness=counts['witness_health']['counts'].get('OK',0)
            sent=counts['target']['n']+counts['witness']['n']
            details.append(f"La première tentative pilote s’arrête avant le déclenchement. "
                           f"Les sondes de santé enregistrent {target} succès sur la cible et {witness} sur le témoin. "
                           f"Le journal compte {p['source']['reads']} lectures de la source et {sent} requêtes client. "
                           "Cette tentative ne fournit ni verdict réseau ni preuve de restauration.")
    if invalid:
        incidents=[]
        for r in invalid:
            why={'clock_id_mismatch':'identités d’horloge distinctes','clock_span_exceeded':'seuil d’horloge dépassé'}.get(r['reason'],'mesure invalide')
            span=fr(int(r['clock_span_ns'])/1e6,6)+' ms' if r['clock_span_ns'] else 'amplitude indisponible'
            label='pilote' if r['stage']=='pilot' else 'principal'
            incidents.append(f"{label} {r['trial']:02} ({why}, {span})")
        details.append('Tentatives invalides — '+', '.join(incidents)+'.')
    details.append('Unités principales sans résultat — '+numbers(q['main']['remaining'])+'.')
    for status,word in [('failed','Défavorables'),('censored','Censurées')]:
        ids=[r['trial'] for r in main if r['status']==status]
        if ids:
            details.append(word+' dans la série principale — '+numbers(ids)+'.')
    if main:
        verdicts=Counter(x['p2'] for x in main)
        require(all(re.fullmatch(r'[A-Z_]{1,48}',k) for k in verdicts),'Verdict réseau inconnu')
        details.append('Verdicts réseau principaux — '+', '.join(f'`{k}` {v}' for k,v in sorted(verdicts.items()))+'.')
    details.append('Les [tentatives P2](synthese/p2/attempts.csv) et leurs [liens de reprise](synthese/concordance/p2-liaisons.csv) distinguent chaque phase.')
    quality=(f"**Qualité de mesure.** {evidence('Fenêtres complètes sur les quatre flux',complete,len(main))}. "
             "La couverture porte sur les lectures de la cible, du témoin et des deux sondes de santé pendant la fenêtre de 60 s.")
    if not main:
        quality="**Qualité de mesure.** Aucune fenêtre principale de 60 s à évaluer sur les quatre flux."
    if treated:
        effect=(f"**Effet réseau.** Sur le bras quarantaine principal (n = {len(treated)}), "
                f"{losses} {'perte stable' if losses==1 else 'pertes stables'} et "
                f"{len(confirmed)} {'blocage attribué' if len(confirmed)==1 else 'blocages attribués'}. "
                "L’attribution requiert cinq échecs consécutifs associés à cinq verdicts distincts de politique. "
                f"{evidence('Témoins principaux conformes',ok_controls,len(controls))}.")
        recovery=(f"**Restauration.** Retrait documenté dans {removed}/{len(treated)} cas. "
                  f"Le retour est établi dans {restored}/{len(treated)} cas par cinq succès consécutifs sur chacun des quatre flux dans les 15 s suivant le retrait. "
                  f"Blocage attribué et restauration vérifiée dans {sum(r['recovered'] for r in confirmed)}/{len(treated)} cas.")
        missing_restore=[r['trial'] for r in treated if not r['recovered']]
        if missing_restore:
            recovery+=' Restauration non établie pour les unités '+numbers(missing_restore)+'.'
        if restored:
            bounds=[max(r['proof']['recovery'][f]['elapsed_ns'][1] for f in FLOWS)
                    for r in treated if r['recovered']]
            recovery+=f" La borne haute maximale du retour sur les quatre flux vaut {fr(max(bounds)/1e9,6)} s."
        if not confirmed:
            effect+=' Aucun blocage attribuable n’est établi sur le plan principal.'
    else:
        effect=('**Effet réseau.** Aucune quarantaine principale exploitable. L’efficacité sur le plan principal reste indéterminée. '
                +evidence('Témoins principaux conformes',ok_controls,len(controls))+'.')
        recovery='**Restauration.** Aucune preuve de restauration sur une quarantaine principale.'
    details.extend([quality,effect,recovery+' [Preuves de rejeu](synthese/p2/proofs.jsonl).',
        'Un contrôle logiciel réussi ne prouve aucun effet réseau.'])
    return '\n'.join(table)+'\n\n'+'\n\n'.join(details)


def closure(d,full):
    f=d/'checks/closure-p2.json'
    if not f.exists():
        return None
    r=load(f)
    token=load(d/'export/status.json')['journal']
    require(full and r['lane']=='p2' and r['kind_removed'] is True and
            r['backup_verified'] is True and r['control_uid_match'] is True and
            r['credential_file_remaining'] is False and r['volumes_remaining']==[] and
            r['campaign_namespaces']==r['remaining_assessments']==0 and
            r['backup_files']>0 and r['journal']==token and r['verified_utc'] and
            all(re.fullmatch('[a-f0-9]{64}',r[k]) for k in ('backup_manifest_sha256','receipt_sha256')),
            'Reçu de fermeture P2 incomplet ou incompatible avec le registre')
    return r

def preparation(records,unavailable):
    text=[]
    if records:
        text=['| Session | TRG | Début UTC | Lectures | Amplitude (ms) | Limite (ms) | Contrôle | Collecteur appelé | Code |',
              '|---|---|---|---:|---:|---:|---|---|---:|']
        for r in records:
            badge='conforme' if r['passed'] else 'refus'
            collect='oui' if r['entered_collect'] else 'non'
            stamp=r.get('start','—')[:19].replace('T',' ')
            version='2.2' if r['id'] in ('historique','s01') else '2.3'
            text.append(f"| [{r['id']}](synthese/prequalification/{r['graph']}) | {version} | {stamp} | {r['count']} | "
                        f"{fr(r['max_offset_span_ns']/1e6,6)} | {fr(r['threshold_ns']/1e6,3)} | "
                        f"{badge} | {collect} | {r['shell_exit']} |")
        text+=['','La limite de 5 ms porte sur l’amplitude des 481 lectures de la fenêtre entière de 120 s.']
    if len(records)>=2:
        text+=['','Les deux refus sous TRG 2.2 ont précédé la reprise. Aucun des deux n’a déclenché le collecteur ni ajouté de tentative.']
    if unavailable:
        text+=['',f'Aucune nouvelle préqualification sous TRG 2.3. Le registre indique « {unavailable} ».']
    elif len(records)>2:
        latest=records[-1]
        decision=('a dépassé la limite et empêché la collecte' if not latest['passed'] else
                  'a satisfait le contrôle et le collecteur a été appelé' if latest['entered_collect'] else
                  'a satisfait le contrôle, sans appel au collecteur')
        text+=['',f"Sous TRG 2.3, la dernière session ({latest['id']}) {decision}."]
        if any(s['shell_exit']==75 and s['passed'] for s in records[2:]):
            text.append('Le code 75 observé après une acceptation ne remet pas en cause le résultat du contrôle d’horloge.')
    text+=['','[Diagnostic antérieur des horloges](synthese/diagnostic/DIAGNOSTIC.md) · '
               '[Diagnostic Docker](synthese/docker/DIAGNOSTIC.md). '
               'Le diagnostic, la préqualification et la vérification des horloges de chaque essai sont distincts.']
    return '\n'.join(text).strip()


def updated_target(d,state,unavailable):
    """Distinguer versions, identifiants de la cible et contrôle d’horloge."""
    count=state['changed_node_ips']
    require(state['installed'] is True and type(state['installer_exit']) is int
            and state['installer_exit']==0 and state['observed_after']=='4.103.0.249122'
            and state['observed_engine']=='29.10.2' and type(count) is int and 0<=count<=3,
            'Mise à jour non confirmée')
    text=(f"Le [programme d’installation](export/docker/intervention.json) a renvoyé le code 0. "
          f"Les versions observées sont Desktop {state['observed_after']} et Engine {state['observed_engine']}. "
          f"Nombre de nœuds dont l’adresse IP dynamique a changé au redémarrage — {count}/3. ")
    waiting=d/'checks/cible-en-attente.json'
    status=load(d/'export/status.json')
    require(status['version']=='2.3-kind','Version de l’intervention discordante')
    if state['admission_ready'] is True:
        target=load(d/'checks/cible-apres.json')
        require(not waiting.exists() and state['identity_verified'] is True and
                state['admission_reason'] is None and target['nodes']==3 and
                target['protocol']==status['protocol'] and target['journal']==status['journal']
                and unavailable not in ('elevation_windows_en_attente','cible_modifiee_apres_mise_a_jour') and
                all(target[k] is True for k in ('docker_ids_verified','agent_uids_match',
                                                'namespace_uids_match','versions_verified')),
                'Identité de la cible non vérifiée')
        return (text+'Le [contrôle de la cible](checks/cible-apres.json) confirme les identifiants '
                'des conteneurs et les UID des agents et des espaces de noms.',False)
    stop=load(waiting)
    require(stop['phase']=='paused_after_update' and state['admission_ready'] is False and
            state['identity_verified'] is False and stop['eligible'] is False and
            unavailable==stop['reason']==state['admission_reason']=='cible_modifiee_apres_mise_a_jour'
            and stop['protocol']==status['protocol'] and stop['journal']==status['journal']
            and stop['changed_node_ips']==count and stop['nodes_checked']==3
            and type(stop['docker_ids_verified']) is bool and stop['prequalification_started'] is False
            and stop['collection_started'] is False,'Suspension après installation incohérente')
    ids=('Les identifiants Docker concordent. ' if stop['docker_ids_verified'] else
         'La concordance des identifiants Docker n’est pas établie. ')
    return (text+ids+'La [vérification de la cible](checks/cible-en-attente.json) '
            'reste insuffisante pour engager P2. Les deux reçus de cible sous TRG 2.2 sont historiques.',True)


def dossier(d,net,v,h,series):
    """La couverture de voie, la clôture des ressources et le verdict sont trois contrôles distincts."""
    filters=load(d/'checks/filtres.json')
    phases,unavailable=sessions(d)
    m=net['summary']['main']
    pending=len(h['pending'])
    vv={r['series']:r for r in series}
    require(len(series)==len(vv) and
            int(vv['p2']['covered'])==m['completed']==h['by_experiment']['p2']
            and m['planned']==int(vv['p2']['plan']) and int(vv['p2']['missing'])==len(m['remaining']),
            'Série P2 discordante')
    require(sum(int(x['plan']) for x in series)==h['denominator']==v['plan'] and
            sum(int(x['covered']) for x in series)==h['covered']==v['observed']
            and v['plan']-v['observed']==len(h['missing'])==h['missing_count'],'Total principal discordant')
    require(Counter(x['status'] for x in rows(d/'export/attempts.csv'))==v['attempts'] and
            sum(v['attempts'].get(k,0) for k in VALID)==v['observed'],'Registre principal discordant')
    require(h['controls_executed']==sum(v['supplementary'].get(k,0) for k in VALID),
            'Décompte des contrôles discordant')
    require((filters['all']==0)==h['complete'] and
            (not h['complete'] or (not h['missing'] and not pending and not h['qualifications_missing']
            and h['controls_executed']==h['controls_expected'] and all(filters[k]==0 for k in ('kindnet','p2')))),
            'Reçu de complétude discordant')
    receipt=closure(d,h['complete'])
    label=phase(net,phases,h['complete'],bool(receipt),pending,unavailable)
    k=load(d/'checks/closure-kindnet.json')
    kclosed=k['kind_removed'] is True and k['backup_verified'] is True
    sentence=(f"La [fermeture kindnet](checks/closure-kindnet.json) est vérifiée avec {k['backup_files']} fichiers sauvegardés."
              if kclosed else "La fermeture kindnet n’est pas attestée.")
    if receipt:
        resource=f"La [fermeture P2](checks/closure-p2.json) est vérifiée avec {receipt['backup_files']} fichiers sauvegardés. La cible a été retirée."
    elif h['complete']:
        resource="La collecte est terminée. Aucun reçu vérifié de fermeture P2 n’est disponible. La clôture des ressources reste à confirmer."
    else:
        resource="La fermeture P2 n’est pas attestée. Un [point de reprise](checks/point-reprise.json) ne vaut pas fermeture."
    if not receipt and not h['complete'] and (d/'checks/point-d6.json').exists():
        snapshot=load(d/'checks/point-d6.json')
        require(snapshot['verified'] and not snapshot['closed'] and snapshot['journal']==load(d/'checks/journal.json')['final_sha256'],'Sauvegarde D6 sans lien au journal')
        resource=f"La cible P2 reste en place. La [sauvegarde partielle vérifiée](checks/point-d6.json) contient {snapshot['verified_files']} fichiers."
    if pending:
        action="Rapprocher les tentatives ouvertes de leurs reçus avant tout nouveau départ."
    elif receipt:
        action="Aucune unité principale restante. Consulter séparément les verdicts scientifiques."
    elif h['complete']:
        action="Vérifier la sauvegarde et le reçu de fermeture."
    elif any(x['status']!='ok' for x in net['done']['pilot'].values()):
        action="La qualification requise a échoué. Les essais principaux restent bloqués."
    elif not net['summary']['available']:
        req=net['summary']['pilot']['remaining']
        action=f"Pilotes encore à qualifier — {numbers(req)}. Les deux qualifications sont nécessaires avant la série principale."
        if req and any(r['stage']=='pilot' and r['trial']==req[0] for r in net['attempts']):
            action+=f" Le prochain essai pilote {req[0]:02} doit conserver le lien de reprise vers sa précédente tentative invalide."
    elif m['remaining']:
        action=f"Reprendre le plan principal à l’unité {m['remaining'][0]:02} après les contrôles requis. Les unités acquises restent closes."
    else:
        action="Rapprocher les contrôles et les autres séries du registre global."
    if not h['complete'] and len(phases)>2 and not phases[-1]['passed']:
        action+=" La dernière préqualification a refusé la collecte. Une nouvelle session exige le respect du seuil d’horloge."
    counts=Counter(x['status'] for x in rows(d/'export/qualifications.csv') if x['lane']=='kindnet')
    meta=(f"Filtres kindnet, P2 et global — {filters['kindnet']}, {filters['p2']} et {filters['all']}. "
          f"Tentatives ouvertes — {pending}. Qualifications kindnet — {counts['ok']} favorables et {counts['failed']} défavorables. "
          f"Contrôles supplémentaires — {v['supplementary'].get('ok',0)} favorables, "
          f"{v['supplementary'].get('failed',0)} défavorables et {v['supplementary'].get('censored',0)} censurés.")
    pre=preparation(phases,unavailable)
    path=d/'synthese/prequalification'
    if (path/'sessions.csv').exists():
        pre+=' [Registre des sessions](synthese/prequalification/sessions.csv).'
    if (path/'temporalite.csv').exists():
        timing=rows(path/'temporalite.csv')
        require(len(timing)==len(net['attempts']) and all(
            t['alias']==r['id'] and t['status']==r['status'] and t['clock_span_ns']==r['clock_span_ns']
            for r,t in zip(net['attempts'],timing)),'Contrôles horaires et tentatives discordants')
        pre+=f" [Vérifications en cours d’essai](synthese/prequalification/temporalite.csv) — {sum(t['clock_valid']=='True' for t in timing)}/{len(timing)} conformes."
    intervention=d/'export/docker/intervention.json'
    if intervention.is_file():
        state=load(intervention)
        diag=rows(d/'synthese/docker/amplitudes.csv')
        require([x['series'] for x in diag]==state['series'],'diagnostic Docker incomplet')
        data={x['series']:x for x in diag}
        def amplitude(x):
            return f"{int(data[x]['span_ns'])/1e6:.6f}".replace('.',',')
        waiting=d/'checks/cible-en-attente.json'
        if state['installed'] is True:
            require('d6' in data,'Diagnostic postérieur à la mise à jour absent')
            outcome,blocked=updated_target(d,state,unavailable)
            if blocked:
                require(not h['complete'] and len(phases)==2 and len(net['attempts'])==1 and not pending,
                        'Collecte incompatible avec la suspension')
                label='Admission P2 suspendue après la mise à jour'
                resource='Aucune nouvelle préqualification tant que la cible reste incertaine. '+resource
        else:
            require(state['installed'] is False and waiting.is_file() and not h['complete'] and
                    unavailable=='elevation_windows_en_attente' and state['identity_verified'] is False
                    and state['installer_exit'] is None,'attente incohérente')
            outcome=state['outcome']
            resource=state['next_action']+' '+resource
            label='Admission suspendue avant préqualification'
        pre+=f"\n\n**Docker Desktop.** {outcome} Sur 160 secondes, l’amplitude atteint {amplitude('d5')} ms avec Docker, puis {amplitude('off')} ms à l’arrêt. Les sauts supérieurs à 1 ms associés à initd passent de {data['d5']['by_initd']} à {data['off']['by_initd']}. La fenêtre sans Docker ne qualifie pas le réseau. [Mesures et chronologie](synthese/docker/DIAGNOSTIC.md)."
        if 'd6' in data:
            pre+=f" Après installation, D6 mesure {amplitude('d6')} ms. Ce diagnostic ne remplace pas la préqualification de 120 s et ne permet pas d’isoler l’effet de la version."
    return label,sentence+' '+resource+' '+action,meta,pre


def generate(d,out):
    d,out=Path(d),Path(out)
    s=d/'synthese'; c=s/'concordance'
    v=load(c/'controle.json')
    cp=load(d/'checks/correction-p14.json')
    exp=rows(c/'series.csv')
    pp=rows(c/'profils.csv')
    h=load(d/'checks/complete.json')
    net=network(d)
    label,decision,meta,pre=dossier(d,net,v,h,exp)
    detail=describe(net)
    attr=d/'synthese/p2-attribution/diagnostic.json'
    if attr.exists():
        a=load(attr)
        stop=load(d/'checks/sortie-s02.json')
        target,*controls=a['flows']
        packet=a['network']
        require(a['status']==stop['status']=='failed' and a['causal']=='indeterminate'
                and target['flow']=='target' and len(controls)==3 and all(c['OK']==c['n'] for c in controls)
                and all(c['restored_high_ns']<=15*10**9 for c in a['flows']),'Diagnostic de perte incohérent')
        obs=' · '.join(f"{r['OK']}/{r['n']}" for r in controls)
        narrative=(f"**Pourquoi P2 s’arrête.** Sur 60 s, {target['TIMEOUT']} des {target['n']} requêtes vers la cible expirent consécutivement. "
                   f"Le serveur témoin et les deux sondes locales restent disponibles ({obs}). "
                   f"Hubble relève {packet['denied_in_window']} rejets `POLICY_DENIED`. "
                   f"Aucun ne fournit l’UID de la règle et aucune des {a['rejected_realizations']} observations Cilium ne permet de l’attribuer selon le protocole. "
                   f"Les quatre flux retrouvent chacun cinq succès consécutifs après retrait. Le pilote reste `{a['status']}` avec le verdict `{a['observed']}`. "
                   f"Le [lanceur](checks/sortie-s02.json) sort au code {stop['exit_code']} avant le démarrage du 04. "
                   "La tentative est close. Une mesure complémentaire demanderait un protocole distinct validant le lien entre le point de terminaison Cilium, le Pod et la règle. "
                   "[Chronologie, attribution et restauration](synthese/p2-attribution/diagnostic.md).")
        detail=narrative+'\n\n'+detail
    q=net['summary']
    p2=q['main']
    total=Counter(v['attempts'])
    breakdown=', '.join(f"{n} {name if n==1 else plural}" for n,name,plural in (
        (total['ok'],'résultat ok','résultats ok'),(total['failed'],'résultat failed','résultats failed'),
        (total['censored'],'censure','censures'),(total['invalid'],'invalidité','invalidités'),
        (total['pending'],'tentative en attente','tentatives en attente')))
    date=(d/'checks/utc').read_text(encoding='utf-8').strip()
    require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(?:Z|[+-][0-9:]+)',date),'Date du relevé invalide')
    profiles={(r['stratum'],r['profile']):r for r in pp}
    def pair(k,p='all'):
        g=profiles[k,p]
        return g['failed']+'/'+g['n']
    def sumrate(k,p='all'):
        group=[profiles[t+'_'+k,p]for t in ('ref','main')]
        return str(sum(int(y['failed'])for y in group))+'/'+str(sum(int(y['n'])for y in group))
    def info(role):return profiles[role,'all']
    results=[]
    for typ,description in [('default','P4 default'),('grace0','P4 grace0'),('sigterm','P4 sigterm'),('all','**P4 ensemble**')]:
        results.append(f'| {description} | {pair("ref_short",typ)} | {pair("main_short",typ)} | {sumrate("short",typ)} |')
    results.append(f'| **P1 longs** | {pair("ref_long")} | {pair("main_long")} | {sumrate("long")} |')
    p14fails=sum(int(r['failed'])for r in pp if r['profile']=='all')
    restored=sum(int(r["failed"])for r in pp if r["profile"]=="all" and r["stratum"].startswith("ref_"))
    p14n=sum(int(r['n'])for r in pp if r['profile']=='all')
    costs=[r for r in rows(s/'p5/rq4-costs.csv')if r['stratum']=='cumulative'and r['window']=='nominal']
    rates=[]
    for t in costs:
        valid=int(t['uniform_reconciled'])+int(t['adaptive_reconciled'])
        result='oui' if t['strict_nominal_pass']=='True' else 'non'
        rates.append(f"| {t['budget_cpm']} | {t['uniform_gets']} / {t['adaptive_gets']} | {fr(float(t['relative_gap'])*100,4)} % | {valid}/60 | {result} |")
    table='\n'.join(results)
    cost_table='\n'.join(rates)
    diag=[]
    file=s/'diagnostic/bilan.csv'
    if file.exists():
        summaries=rows(file)
        left,right=summaries[0],summaries[-1]
        require(left['count']==right['count'],'Fenêtres diagnostiques non appariées')
        diag.append(f"Lors du diagnostic antérieur à la reprise 2.3, sur deux fenêtres de même durée, l’amplitude passe de {fr(int(left['span_ns'])/10**6,6)} à {fr(int(right['span_ns'])/10**6,6)} ms après l’arrêt temporaire du service Ubuntu. "
                    f"Les {right['steps']} appels de mise à l’heure observés dans la dernière trace persistent. Les variations s’accumulent même quand chacune est petite. "
                    "Ces deux fenêtres ne servent pas à autoriser la collecte.")
    if (s/'prequalification/sessions.csv').exists():
        latest=rows(s/'prequalification/sessions.csv')[-1]
        diag.append(f"![Préqualification P2 · {latest['id']}](synthese/prequalification/{latest['graph']})")
    diagnostic='\n\n'.join(diag)
    pv=q['pilot']
    qualified=sum(x['status']=='ok' for x in net['done']['pilot'].values())
    notes={'p1':f"Longs historiques, {pair('ref_long')} défavorables. {v['long_strict']} suivis stricts",
           'p2':f"Pilotes qualifiés {qualified}/{pv['planned']}. Blocages attribués dans la série principale {p2['confirmed']}",
           'p3':f"{v['waves_first']} premières vagues exploitables",
           'p4':f"Courts historiques, {pair('ref_short')} défavorables. {v['global_linux']} fins globales",
           'p5':"Budgets comparables en GET/min — "+', '.join(map(str,v['comparable_budgets']))}
    series_table='\n'.join(f"| {r['series'].upper()} | {r['covered']}/{r['plan']} | {r['missing']} | {r['failed']} | {r['invalid_attempts']} | {notes[r['series']]} |" for r in exp)
    coverage=(f"{v['observed']}/{v['plan']} unités principales et {h['controls_executed']}/{h['controls_expected']} contrôles. "
              f"Pilotes P2 qualifiés {qualified}/{pv['planned']}. P2 principal {p2['completed']}/{p2['planned']}.")
    state=f"""# État de la campagne · {date}

**{label}.** {coverage}

| Série | Couverture | Manquants | failed | Invalides | Mesure |
|---|---:|---:|---:|---:|---|
{series_table}

{meta}

## Voie P2

{detail}

## Préqualification et clôture

{pre}

{decision}

[Rapport](RAPPORT_TRG_KIND_FR.md) · [Lacunes du plan](export/missing.csv) · [Validation](VALIDATION.md) · [Rejeu](REJEU.md)
"""
    report=f"""# TRG sur kind · Rapport de vérification du {date[:10]}

**{label}.** {coverage}

La correction historique a rétabli {restored} verdicts défavorables. La synthèse P1/P4 est passée de {p14fails-restored} à {p14fails} sur {p14n} essais principaux. Les registres les comptaient déjà.

[État de la campagne](STATUS.md) · [Matrice principale](export/coverage.csv) · [Tentatives](export/attempts.csv) · [Contrôles](export/supplementary.csv) · [Validation](VALIDATION.md)

## Correction des verdicts P1/P4

La synthèse d’origine écrivait « retained » dans le champ du verdict historique. Le comptage de « failed » rendait donc zéro, y compris pour les essais défavorables. Le [calcul corrigé](analyse/p14/synthese.py) garde l’indicateur d’inclusion dans « included ». Il exige pour chacune des 50 tentatives historiques retenues une jointure unique avec la couverture puis le registre des tentatives. Une référence absente ou contradictoire arrête le calcul. Le statut technique de la première tentative de B03 sigterm et la reprise scientifique demeurent distincts.

| Profil | Historique, failed/n | Reprise, failed/n | Cumul |
|---|---:|---:|---:|
{table}

Les lignes de profil détaillent le total P4. Elles ne s’y ajoutent pas. Toutes séries confondues, les {sum(total.values())} tentatives principales comprennent {breakdown}. Les résultats scientifiques défavorables restent dans les {v['observed']} résultats couverts.

Le [comparatif automatique](checks/correction-p14.json) retrouve {cp['changed_verdict_cells']['essais.csv']} libellés historiques corrigés et {cp['changed_verdict_cells']['profils.csv']} compteurs affectés, y compris les sous-groupes ciblés. Il confirme l’identité des autres cellules comparables des deux tableaux et des sept autres fichiers de synthèse, dont les chronologies, durées, intervalles, signes et effectifs. Les [bornes de mesure](synthese/p14/signes.csv) décrivent l’incertitude temporelle. Les IC à 95 % proviennent des blocs, vagues ou paires entières.

## RQ1 · Sensibilité des sources historiques

Les [dates sources](reference/history/timestamps.csv) et les [appariements](historique/rq1-pairs.csv) donnent une médiane de 18 s sur 944 observations Rekor (IC 16 à 20,5) et de 1 056,1965 s sur 274 écarts NVD moins OSV (IC 0,457 à 1 977,94). GHSA moins OSV passe de 86 422 s sur 253 paires à 11 304,562 s sur 155 paires après exclusion de mai 2022. La sensibilité au filtre est importante. Il manque 25 réponses OSV, 23 GHSA et une NVD, avec une erreur NVD. Les 56 observations Rekor sans début de validité restent exclues. [Résultats et IC](historique/historical.json). Ces délais ne s’ajoutent pas à la chronologie TRG.

## RQ2 · Décision, état et éviction

Pour les 45 essais courts de reprise, les médianes de t₀ à la confirmation API valent 37,406 à 37,420 s pour default, 4,717 à 4,732 s pour grace0 et 4,974 à 4,986 s pour sigterm. Le délai de grâce et la réaction de PID 1 changent ensemble. TRG demande zéro réplique avant l’éviction. La transition interne est datée en début de réconciliation. Elle ne mesure pas l’écriture du statut. Sur 81 observations de reprise hors pilotes, 11 PUT permettent de resserrer l’intervalle d’état. Les 70 autres cas conservent les bornes GET. [Décomposition et chronologies](synthese/p14/RQ23.md) · [Attribution et conflits](synthese/p14-put/RQ23-put.md).

## RQ3 · Observations API, CRI, Linux et réseau

**Durée de suivi.** P1 atteint les 60 s sur {info('ref_long')['covered']}/5 longs historiques et {info('main_long')['covered']}/5 nouveaux, soit {v['long_strict']}/10. Le suivi indépendant de 04 est couvert. Il ne prolonge pas l’historique de 59,923182 à 59,976021 s. Les remplacements observés dans les longs 04 et 05 sont conservés.

**Fin Linux.** P4 confirme {info('ref_short')['global_confirmed']}/45 fins globales historiques et {info('main_short')['global_confirmed']}/45 de reprise, soit {v['global_linux']}/90. Les 20/45 stabilités simultanées strictes historiques mesurent autre chose. La présence Linux après confirmation est certaine dans 53/90 cas après API et 23/90 après CRI, ces derniers concernant des remplaçants. B20 et B22 sigterm restent censurés. Les dix triplets ciblés prolongés ont 30 fins globales confirmées, sans modifier les dix censures historiques dont B12. Voir les [séquences](synthese/p14/sequences.csv).

**Comparaison.** Depuis la publication sur 30 triplets, grace0 − sigterm vaut −0,271 à −0,240 s en médiane pour l’API confirmée (IC −0,494 à −0,231), et +2,193 à +2,315 s pour le CRI confirmé (IC +1,964 à +4,309). Les six ordres apparaissent cinq fois. Le classement s’inverse. Pour l’API depuis l’état borné les signes sont moins nets, avec 11 indécidables sur 30 et p ajusté de Holm de 0,401. La sensibilité aux PUT directement reliés donne 0,1975.

![Contrastes P4](figures/p4.svg)

### P2 · {label}

{coverage}

{detail}

### Préqualification et clôture

{pre}

{diagnostic}

{meta}

{decision}

## RQ4 · Coût et délai des consultations

| Budget nominal | GET Uniform / Adaptive | Écart agrégé | Compteurs rapprochés | Coût comparable |
|---:|---:|---:|---:|---|
{cost_table}

Les 60 paires sont complètes. Le GET tardif historique 120-24 commence à +72,001855524 s après le début du relevé utile et précède le relevé final. Il explique 142 GET nominaux pour 143 incréments. L’accord entre relevés ne modifie pas le critère initial. L’écart individuel de 2,421 % à 180-20 reste diagnostique. Le seuil de 2 % porte sur le budget agrégé. Les sept intervalles PUT UTC et API monotones historiques disjoints restent isolés.

Les 1 440 événements sont détectés à 10 s. À 180 uniquement, le critère de coût est rempli. La différence appariée de délai Adaptive − Uniform en High est bornée entre −0,936 et −0,405 s (IC descriptif −1,133 à −0,206), en Low entre +0,505 et +1,035 s (IC +0,168 à +1,363). En Medium l’IC inclut zéro, sans démonstration d’équivalence. Les réglages de fraîcheur sont 6/9 s à 120 et 4/6 s à 180. La comparaison porte sur ces configurations natives, sans limiteur global. Les fenêtres brèves ne garantissent pas l’absence de famine. [Analyse par classe](synthese/p5/RQ4.md) · [Sensibilité PUT](synthese/p5-put/RQ4-put.md)

![Mesures P5](figures/p5.svg)

## RQ5 · Vagues et concurrence

Les {v['waves_first']} premières vagues exploitables sur 160 donnent 2 935 confirmations finales à 10 s sur 5 680 observations. Quatre premières tentatives invalides à 80 laissent 320 occurrences inconnues. Le cinquième incident concerne une reprise de la vague p3-04-80-4. Les bornes sont 48,9 à 54,2 % sur les 6 000 occurrences de 80 manifestes à couche commune. Sur les vagues de 80, 2 167 premières séquences donnent 792 confirmations finales à 10 s sur 2 880 mesurables. Les quatre compléments passent les contrôles stricts. La convergence à 60 s ne démontre pas une stabilité continue de 60 s.

À 80, la comparaison de 1 à 8 réconciliations donne −5,87 s en médiane sur 9 paires comparables (IC −7,47 à −4,41). Sur la reprise seule, l’attente moyenne en file passe en médiane de 5,31 à 2,01 s et le CPU de 3,46 à 4,44 s par vague. Parmi les comparaisons adjacentes, seul le passage de 2 à 4 à 40 artefacts franchit le seuil après correction sur 15 tests par taille (−1,09 s, 10 paires, p ajusté 0,02930). La famille de tests est un choix analytique. Les deux nœuds partagent un hôte. Ces mesures ne suffisent pas à établir un goulot causal. [Vagues et coûts](synthese/p3/RQ5.md) · [Contrastes adjacents](synthese/p3-adjacent/RQ5-adjacent.md) · [Première et dernière confirmations](synthese/p3-temps/horizons.csv)

![Convergence P3](figures/p3.svg)

Référence de ce lot `{BASE}`. La correction des verdicts historiques est comparée à `{P14_BASE}`. [Procédure et conditions de reprise](REJEU.md).
"""
    out.mkdir()
    for name,content in [('STATUS.md',state),('RAPPORT_TRG_KIND_FR.md',report)]:
        (out/name).write_text(content,encoding='utf-8')
if __name__=='__main__':generate(*map(Path,sys.argv[1:]))
