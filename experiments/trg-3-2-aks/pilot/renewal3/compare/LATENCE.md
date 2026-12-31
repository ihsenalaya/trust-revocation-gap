# Phase de lecture et durée des accès au journal

Le [tableau des durées](latency-A.csv) porte sur les essais C09, C10 et C11. Toutes les valeurs de temps du CSV sont en nanosecondes. La fenêtre couvre les renouvellements sous trafic, jusqu'au retrait définitif, avec la garde temporelle de 5 ms. L'échantillon est celui du banc, aux latences naturelles de l'API. Il n'y a pas d'injection de retard.

## Trois niveaux d'observation

| Essai | Observations signées | Lectures distinctes bornées | Sans nouvel encadrement | Opérations avec GET détaillés | GET détaillés | Fenêtres croisant un CAS |
|---|---:|---:|---:|---:|---:|---:|
| C09 | 132 | 41 | 91 | 7 | 40 | 3 / 41 |
| C10 | 136 | 42 | 94 | 8 | 53 | 4 / 42 |
| C11 | 127 | 32 | 95 | 0 | 0 | 0 / 32 |

1. Un événement signé décrit l'état du bail. La même paire de temps `requested_mono_ns` et `received_mono_ns` peut être enregistrée à nouveau lors de plusieurs observations successives. Ces répétitions ne renseignent pas la durée d'une nouvelle lecture. La classe `held` les laisse vides dans `Txx/reads.csv`. Un blanc ne signifie jamais une latence nulle.
2. Les fenêtres distinctes incluent les étapes de lecture et de décision. En cas de succès, elles débutent avant la première lecture du journal et finissent après réception du corps de la seconde. Elles comprennent les lectures de l'évaluation, de la décision, de l'ancre et les vérifications intermédiaires. Pour une lecture indisponible, les bornes du diagnostic signé encadrent la tentative interrompue. La ligne `available_windows` regroupe ces deux chemins et inclut, sur C11, la restauration initiale. La ligne `renewal_allow` ne retient que les confirmations de renouvellement.
3. Le détail de chaque GET n'est émis que lors de certaines erreurs ou reprises. Les durées incluent les traitements locaux de la fonction d'accès. Sur C11, aucune observation dans la fenêtre n'a ce détail. Les quantiles de GET pour C09 et C10 sont conditionnels aux cas diagnostiqués. Ils ne décrivent ni tous les GET ni l'ensemble de la charge côté serveur.

## Que montre le décalage visé de 650 ms sur A ?

Les lectures des 31 nouvelles générations autorisées de C11 commencent entre 677,215 et 699,766 ms dans la seconde UTC. Ce moment vient après le début du cycle local, qui comprend d'autres contrôles. Leur durée médiane est de 72,975 ms, leur p95 de 177,427 ms et leur maximum de 210,039 ms. La marge entre fin du CAS et début de la lecture de la génération confirmée va de 466,872 à 616,444 ms. Ce sont des valeurs mesurées aux deux extrémités du journal et de l'agent, pas un budget de latence garanti.

Sur C10, les quatre fenêtres d'indisponibilité observées croisent chacune une écriture du journal. Sur C09, trois des quatre la croisent. Sur C11 aucun recouvrement n'apparaît parmi les 32 fenêtres bornées. Les 95 fenêtres non renseignées et les écritures des autres objets empêchent de conclure à l'absence de concurrence sur l'ensemble des appels. Le décalage s'accompagne d'autres changements de protocole et de logiciel. Un recouvrement de bornes permet une concurrence, sans établir l'ordre effectif à l'intérieur de l'API. L'absence de recouvrement n'exclut pas une décision ou une ancre encore en cours de propagation.

## Recalcul

Depuis ce dossier, `python -I -B latency.py --through 11` contrôle les pièces publiques `T09` à `T11` et reproduit le tableau. La variante `--through 12` exige les pièces de C12. Pour les générer sur le périmètre privé autorisé après `project.py`, appeler `python -I -B latency.py --private DOSSIER_ESSAI` dans un processus distinct par acquisition. Le lecteur rapproche les empreintes des copies déjà relues, le rejeu privé authentifié, les générations et les dénominateurs. Il n'effectue aucune nouvelle lecture distante.

Dans les répertoires `Txx`, les temps monotones sont relatifs à la borne basse du premier CAS de renouvellement, commune aux processus du même hôte. `phase_ns` est la fraction de seconde estimée à partir de la paire UTC et monotone du reçu, sans date absolue. Pour `CAS_end_to_granted_read`, le calcul soustrait la borne haute du CAS au début de la lecture qui confirme la même génération. Pour `overlaps`, tout contact entre intervalles fermés compte, une fois par fenêtre. `CAS_touched` élimine les doublons par génération parmi les engagements de renouvellement. Les deux décomptes restent vides sans observation de leur catégorie. Les quantiles sont calculés par rang supérieur, sans interpolation, sur les seuls intervalles renseignés. À 31 observations, p99 est le maximum.
