"""Comparaison de deux observations indépendantes. Les dénominateurs restent locaux."""
from gate import expect,read,rows
import veilles
def sec(r):return ' à '.join(f"{int(r[k])/1e9:.3f}".replace('.',',')for k in ('lower_ns','upper_ns'))
def summarize(root,out):
    margins=veilles.replay(root,out/'veilles.csv')
    expect({k:n for (p,k),n in margins.items() if n<0}=={'policies':-9353215,'ata':-3070573},'déficits')
    timing=[];exposures=[]
    for phase in ('instrument','acquisition'):
        d=root/'export'/phase/'synthese'
        [row]=rows(d/'attempts.csv')
        expect(row['restored']=='True' and row['private_match']=='True','restauration')
        t={r['checkpoint']:r for r in rows(d/'timeline.csv')if r['flow'] in ('','target')}
        timing.append(t)
        x={r['flow']:r for r in rows(d/'flows.csv')if r['period']=='exposure'}
        exposures.append(x)
        expect(all(x[k]['OK']==x[k]['n']=='240' and x[k]['coverage']=='True'for k in ('target_health','witness','witness_health')),'témoins')
        if phase=='instrument':
            events=[r for r in rows(d/'links.csv') if r['decision_series']=='True']
            expect(len(events)==len({r['event']for r in events})==len({r['probe']for r in events})==5 and row['status']=='ok','série')
        else:
            expect(row['reason']=='lifecycle:ValueError' and row['status']=='failed' and row['denials']=='0'
                   and not rows(d/'links.csv') and row['raw_direct']=='0' and
                   int(row['raw_independent'])+int(row['raw_rejected'])==int(row['raw_dropped']),'continuité')
    p=['## Pourquoi le pilote 01 ne qualifie pas la voie']
    p.append(f"Le premier pilote d’acquisition présente **{exposures[1]['target']['TIMEOUT']} expirations sur {exposures[1]['target']['n']} requêtes cible**. Le témoin et chacun des deux contrôles de santé ont réussi 240/240 requêtes pendant les 60 s. Les quatre flux ont ensuite satisfait la règle de cinq succès après le retrait par UID et version de la règle. Le contrôle instrumental avait enregistré {exposures[0]['target']['TIMEOUT']}/{exposures[0]['target']['n']} expirations sur sa propre cible.")
    p.append(f"Sur {row['raw_dropped']} rejets du pilote, Hubble n’a fourni aucun UID direct. Le rapprochement local avec les réalisations Cilium donne {row['raw_independent']} correspondances candidates et {row['raw_rejected']} rejets sans liaison. Le contrôle de continuité, obligatoire pour toute attribution, échoue. **Zéro sonde admissible pour une attribution causale.** Le verdict `failed · REACHABILITY_LOSS · indeterminate` est définitif dans cette phase. Le pilote 04 n’a pas démarré.")
    p.append("Les huit surveillances ont renvoyé des segments avec code 0. La dernière lecture de NetworkPolicy finit **9,353215 ms** avant la borne commune et celle d’ArtifactTrustAssessment **3,070573 ms** avant. L’horloge est conforme. Ces écarts portent sur la couverture finale des objets, après le retrait et la récupération. Le seuil d’horloge ne fournit aucune tolérance sur cette couverture. [Huit flux et écarts signés](veilles.csv) · [Segments](../checks/veilles/acquisition.json).")
    p.append("Dans `p2_live.resource_watch`, le dernier horodatage précède l’écriture durable du segment. Le signal de fin peut être reçu avant l’itération suivante. Deux surveillances s’arrêtent ici après 20 segments et les six autres après 21. Le rejeu privé `p2_replay.continuity` refuse la fin trop courte. Le rejeu public recalcule les deux déficits, conserve les observations HTTP et refuse toute attribution. Le moment précis d’une éventuelle suspension du processus reste inconnu.")
    lines=['| Depuis t0, en secondes | Contrôle instrumental | Pilote 01 |','|---|---:|---:|']
    for k,label in [('creation','Création API'),('first_loss','Première expiration observée'),('loss_confirmation','Cinquième perte consécutive'),('first_attributed_event','Premier paquet attribué'),('attribution','Confirmation attribuée'),('removed','Retrait de la règle'),('recovered','Récupération de la cible')]:
        lines.append('| '+label+' | '+' | '.join(sec(t[k]) if k in t else 'Indéterminé' for t in timing)+' |')
    p.append('\n'.join(lines))
    p.append("Les bornes renvoient à la publication signée, aux heures de fin des sondes et aux requêtes API. Les deux lignes de temps correspondent à des exécutions distinctes, chacune d’effectif un. [Cinq appariements du contrôle](../export/instrument/synthese/links.csv) · [Chronologie du pilote](../export/acquisition/synthese/timeline.csv).")
    p.append("![Chronologies du contrôle et du pilote](chronologies.svg)")
    p.append("Le [correctif isolé](../correctif/watch.patch) attend un segment normal commencé après le signal de fin, avec la dernière version de ressource et sans réessayer les erreurs. Il a passé sept tests hors ligne et une observation réelle en lecture seule sur huit flux vides. Cette vérification exclut les changements de politique et le trafic applicatif. Une nouvelle qualification indépendante serait nécessaire avant une autre acquisition. [Reçu du contrôle en lecture seule](../checks/veille-direct.json).")
    graph=['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="330" viewBox="0 0 960 330"><title>Temps depuis la révocation en secondes</title><rect width="960" height="330" fill="#f3f6fa"/><g fill="#163249" font-family="DejaVu Sans, sans-serif"><text x="22" y="34" font-size="21" font-weight="bold">Deux quarantaines inter-nœuds hors matrice</text><text x="22" y="60" font-size="14">Milieux des bornes, en secondes après publication. Le trait gris marque la fin du suivi.</text>']
    for i in range(0,81,10):
        x=160+i*9.5
        graph.append(f'<path d="M{x} 90v158" stroke="#d3dce6"/><text x="{x}" y="84" font-size="12" text-anchor="middle">{i}</text>')
    for i,t in enumerate(timing):
        y=130+80*i
        def pos(k):return 160+9.5*(int(t[k]['lower_ns'])+int(t[k]['upper_ns']))/2e9
        graph.append(f'<text x="22" y="{y+4}" font-size="15">{"Contrôle" if not i else "Pilote 01"}</text><path d="M160 {y}H{pos("stop")}" stroke="#8495a8" stroke-width="2"/><path d="M{pos("stop")} {y-10}v20" stroke="#8495a8" stroke-width="3"/>')
        for k,col,dy in [('creation','#364e9d',-1),('first_loss','#ac4907',1),('attribution','#05796c',-1),('removed','#364e9d',-1),('recovered','#05796c',1)]:
            if k not in t:continue
            x=pos(k)
            graph.append(f'<circle cx="{x}" cy="{y}" r="5" fill="{col}"/><text x="{x}" y="{y+dy*19+4}" text-anchor="middle" fill="{col}" font-size="13">{(x-160)/9.5:.2f}</text>')
    graph.append('<text x="22" y="281" font-size="14">Au-dessus du trait · création, confirmation attribuée si admise, retrait</text><text x="22" y="307" font-size="14">En dessous · première expiration, récupération de la cible</text></g></svg>')
    (out/'chronologies.svg').write_text(''.join(graph)+'\n')
    return '\n\n'.join(p)
