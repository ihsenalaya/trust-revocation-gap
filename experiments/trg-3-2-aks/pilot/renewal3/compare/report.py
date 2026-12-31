"""Produce a descriptive, node-stratified report from public projections only."""
import argparse
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare as c
import detail


def ms(t):
    return 'indét.' if t is None else f'{t/1e6:.6f}'.replace('.',',')


def range_ms(x,y):
    if x is None or y is None:return 'indét.'
    return f'{ms(x)} à {ms(y)}'


def generate(stop):
    entries=c.regenerate(range(9,stop+1))
    data=[detail.get(n) for n in range(9,stop+1)]
    counts=[z[0] for z in data]
    states=[r for z in data for r in z[1]]
    endings=[r for z in data for r in z[2]]
    entries.update({'renewals.csv':c.encode(counts),'mode.csv':c.encode(states),'closures.csv':c.encode(endings)})
    infos={r['run']:r for r in c.tab(entries['indicators.csv'])}
    totals={(r['run'],r['actor'],r['phase']):r for r in c.tab(entries['totals.csv'])}
    diffs=c.tab(entries['differences.csv'])
    def observed(r,k,actor='target',key='failed'):
        row=totals.get((r,actor,k))
        if not row or not row['n']:return 'indét.'
        return f"{row[key]}/{row['n']}"
    title='# Comparaison descriptive des renouvellements'
    if stop<12:title+=' • résultats partiels'
    lines=[title,'',
        'Chaque ligne représente une seule acquisition. Une même interruption peut toucher plusieurs flux à la fois. Les lettres A et B désignent des nœuds du même cluster. Voir le [protocole et les limites](../README.md).','',
        '| Nœud | Essai | Échecs cible, fenêtre native | Échecs cible, 120 s comparables | Secondes avec échec sur 120 | Échecs témoin, acquisition entière | Continuité | Verdict intégré |',
        '|---|---|---:|---:|---:|---:|---|---|']
    for run in sorted(infos,key=lambda z:(infos[z]['node'],z)):
        row=infos[run]
        blocks=totals.get((run,'target','matched'),{}).get('blocks_with_failure','indét.')
        lines.append(f"| {row['node']} | {run} | {observed(run,'decision')} | {observed(run,'matched')} | {blocks} | {observed(run,'full','witness')} | {row['continuity']} | {row['verdict']} |")
    lines+=['','La fenêtre native R2 commence avec les sondes alors que la cible est déjà autorisée. La fenêtre native R3 commence à la décision de réautorisation en cours de trafic. Toutes deux finissent avant la décision définitive de retrait. Le complément de 120 s utilise les mêmes créneaux relatifs au retrait définitif. Un échec pendant la réouverture reste dans la mesure native.','',
      '| Nœud | Paire | Écart des échecs sur 120 s, points de pourcentage | Générations pending | Lectures indisponibles | Engagements TRUSTED |',
      '|---|---|---:|---:|---:|---:|']
    for pair in diffs:
        x,y=pair['reference'],pair['successor']
        delta=str(pair['delta_failed_pp']).replace('.',',') if pair['delta_failed_pp'] is not None else 'indét.'
        def both(k):
            a,b=infos[x]['matched_'+k],infos[y]['matched_'+k]
            return f'{a} → {b}' if None not in [a,b] else 'indét.'
        lines.append(f"| {pair['node']} | {x} → {y} | {delta} | {both('pending')} | {both('unavailable')} | {both('trusted_commits')} |")
    lines+=['','## Renouvellements sous trafic avant le retrait définitif','',
       'Chaque renouvellement doit avoir une génération distincte et un engagement du journal dans la fenêtre native. Une confirmation exige une mise à jour autorisée, appliquée, signée, ni provisoire ni expirée, pour cette génération et son empreinte avant le retrait. Le grant actif au démarrage sur R2 et la réautorisation explicite sur R3 sont exclus. Les 120 s comparables constituent une autre fenêtre, sans objectif de 31.','',
       '| Essai | Génération exclue | Engagements | Confirmations / objectif | Générations pending | Lectures indisponibles | Autorisations en retard | Expirations | Engagements sur 120 s |',
       '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for z in counts:
        lines.append(f"| {z['run']} | {z['excluded_generation']} | {z['renewal_committed']} | {z['confirmed']}/{z['objective']} | {z['pending']} | {z['unavailable']} | {z['lagged']} | {z['expired']} | {z['matched_committed'] if z['matched_committed'] is not None else 'indét.'} |")
    lines+=['','## Disponibilité des deux modes, cible dans les deux sens','',
        'Les créneaux sur connexion déjà fermée restent des échecs de disponibilité. Aucune opération applicative n’y est émise. Ils ne prouvent aucun refus réseau. Les colonnes d’émission comptent les écritures applicatives achevées, sans compter les SYN.','',
        '| Essai | Fenêtre | Succès neufs | Succès persistants | Émissions persistantes | Créneaux déjà fermés |',
        '|---|---|---:|---:|---:|---:|']
    for z in counts:
        for phase,name in [('decision','native'),('active','dès réouverture'),('matched','120 s'),('post_T2','après retrait final')]:
            q={v['mode']:v for v in states if v['run']==z['run'] and v['phase']==phase and v['actor']=='target'}
            if not q:continue
            u,v=q['new'],q['persistent']
            lines.append(f"| {z['run']} | {name} | {u['response_ok']}/{u['n']} | {v['response_ok']}/{v['n']} | {v['sent']} | {v['closed_closed']} |")
    lines+=['','Le serveur des sondes ferme la connexion après 4 s sans nouvelle trame. Le client ne rouvre jamais une connexion persistante perdue. Le code applicatif response_reset inclut une fin de flux et ne démontre aucun paquet RST. Le rapprochement des délais côté récepteur figure dans [closures.csv](closures.csv).','',
        '## Réautorisation en cours de trafic','',
        'Les colonnes d’échecs commencent à des étapes successives de la même réautorisation. Elles se recouvrent. La dernière colonne dénombre les réceptions côté cible ou client d’opérations émises pendant le refus temporaire. Une réception après l’autorisation n’est pas une réception pendant le refus.','',
        '| Essai | Décision → activation, ms | Échecs depuis décision | Depuis engagement | Depuis activation | Reçues pendant puis après le refus |',
        '|---|---:|---:|---:|---:|---:|']
    for n in range(11,stop+1):
        run=f'C{n}';d=c.HERE/run
        m=c.tab((d/'milestones.csv').read_bytes())[1]
        q=[r for r in c.tab((d/'recovery.csv').read_bytes()) if 'target' in r['flow']]
        number='indét.'
        if all(r['received_in_denial'] is not None for r in q):
            number=f"{sum(r['received_in_denial'] for r in q)} puis {sum(r['deferred'] for r in q)}"
        lines.append(f"| {run} | {range_ms(m['T2_lo_ns'],m['T2_hi_ns'])} | {observed(run,'decision')} | {observed(run,'commit')} | {observed(run,'active')} | {number} |")
    lines+=['','## Retrait définitif','',
        '| Essai | Décision → activation, ms | Décision → début du refus stable commun, ms | Confirmation commune, ms | Succès initiés après activation sur la cible |',
        '|---|---:|---:|---:|---:|']
    for run in sorted(infos,key=lambda z:(infos[z]['node'],z)):
        r=infos[run]
        lines.append(f"| {run} | {range_ms(r['T2_lo_ns'],r['T2_hi_ns'])} | {ms(r['T4_ns'])} | {ms(r['T4_confirm_ns'])} | {observed(run,'post_T2',key='ok')} |")
    lines.append('')
    for d in diffs:
        rendered=(f"L’écart de début du refus stable commun est de {ms(d['T4_delta_ns'])} ms." if d['T4_delta_ns'] is not None
                  else "L’écart de début du refus stable commun est indéterminé, faute de deux intervalles établis sur les quatre flux cible.")
        lines.append(f"Sur {d['node']}, l’écart R3 moins R2 du délai d’activation est borné entre {ms(d['T2_delta_lo_ns'])} et {ms(d['T2_delta_hi_ns'])} ms. {rendered}")
        lines.append('')
    lines+=['Ces bornes proviennent des deux horodatages encadrés. Les valeurs de refus stable dépendent de la cadence des sondes. Elles ne donnent pas un intervalle de confiance statistique. Les nœuds ne sont pas randomisés, l’ordre des versions reste fixe et la réautorisation sous trafic ne figure que dans R3. On ne peut isoler ni un effet causal du code, ni la contribution de chaque mécanisme, ni la probabilité d’échec sur une autre exécution.','']
    entries['COMPARAISON.md']='\n'.join(lines).encode('utf-8')
    return entries


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--through',type=int,choices=[11,12],default=12)
    cli.add_argument('--out',type=Path)
    args=cli.parse_args()
    entries=generate(args.through)
    if args.out:
        c.seal(args.out,entries)
    print(c.digest(c.manifest(entries)))
