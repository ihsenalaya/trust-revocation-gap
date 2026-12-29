# P2 · Contrôle public des flux et des verdicts

Depuis la racine de la copie publiée, avec Python 3.10 ou plus récent et sa bibliothèque standard, choisir un nom de sortie encore libre.

```sh
python3 -I -B analyse/p2/replay.py export/p2 OUT
python3 -I -B analyse/p2/test_replay.py export/p2
python3 -I -B analyse/p2/diagnostic_attribution.py export/p2 DIAGNOSTIC
python3 -I -B analyse/p2/test_attribution.py export/p2
```

Le code **0** signifie que les preuves permettent de reproduire les verdicts publiés. Il peut accompagner une campagne incomplète. Le code **3** indique un désaccord, une preuve non vérifiable ou une destination inutilisable. Le contrôle global de couverture reste séparé. Le programme ouvre uniquement `plan.jsonl` et `attempts.jsonl` dans l’export, sans importer le contrôleur, le rejeu privé ou l’extracteur. Il refuse de réécrire une sortie existante.

## Lecture des résultats

- `summary.json` compte séparément les pilotes 01 et 04 et les 40 essais principaux. Une tentative invalide ne remplit aucun emplacement. Les essais principaux exigent les deux qualifications et l’ordre du plan. Une reprise ne compte qu’une fois.
- `missing.csv` liste les seuls emplacements principaux en attente. `attempts.csv` résume chaque tentative. Une cellule vide indique une mesure non établie.
- `proofs.jsonl` conserve les durées, les identifiants locaux, les quatre flux, les bornes du suivi et les motifs. Les instants sont en nanosecondes relatives à une origine propre à chaque horloge et chaque tentative. Les coûts CPU sont ceux des sondes. On ne compare pas les alias entre tentatives.

Dans l’export de référence, le pilote 01 est invalide avant toute révocation. L’amplitude des écarts UTC moins monotone, origine incluse, atteint **49 619 590 ns** pour une limite de **5 000 000 ns**. On compte 16 sondes de santé de la cible, 14 du témoin, trois lectures de source et aucune requête HTTP du client. L’unique échantillon Cilium ne contient aucun flux. Les effets de la politique restent inconnus. Les 40 emplacements principaux restent en attente.

## Règles de vérification

Le calcul contrôle les identités, les trajets, les ports, les retours HTTP, le délai configuré de 180 ms et la programmation à 250 ms. Cinq succès consécutifs sur chaque flux doivent précéder le départ. Une rupture de séquence ou plus de 500 ms entre débuts successifs interrompt la série. La fenêtre principale dure 60 s. Une perte de joignabilité peut être mesurée sans attribution.

Pour une quarantaine, le calcul relie la mutation de source à la lecture, à la décision, à la sélection du seul serveur cible et à la création de la règle. Il recoupe les UID, adresses et versions avec les observations continues. Chacun des cinq refus ou délais expirés consécutifs doit avoir un rejet TCP entrant distinct dans ses bornes temporelles. L’UID doit venir des étiquettes de règle ou de deux réalisations Cilium identiques encadrant le paquet. Les témoins doivent rester disponibles. Le retrait exige les préconditions d’UID et de version après la fenêtre. Chaque flux doit ensuite présenter cinq succès consécutifs dans les 15 s. Le témoin sans révocation demande cinq transmissions appariées à des sondes distinctes, sans rejet.

La comparaison au verdict privé intervient après le calcul. Elle porte aussi sur les sondes, les événements et les délais retenus quand une mesure est terminée. Une attribution insuffisante reste indéterminée. Si les données ne permettent même pas de reproduire le motif de clôture, le programme refuse la validation.

## Limites

L’export rapproche des alias, des observations et des mesures projetées. Leur provenance, les signatures originales, la chaîne OCI et l’exhaustivité des journaux restent à vérifier sur les pièces privées. La comparaison publique ne rétablit aucune identité. Les scénarios de quarantaine et de transmission testent le code sur des entrées fabriquées en mémoire ou sur des copies temporaires. Ils ne constituent pas une qualification du laboratoire et ne figurent dans aucune table expérimentale.

## Filiation 2.3

Le rejeu indépendant exige les deux qualifications dans l’ordre, avec attribution et récupération pour le premier pilote. Un résultat validé défavorable reste dans la chaîne des tentatives. Une preuve absente ou non attribuable ne qualifie aucun pilote. Le lot conserve la tentative invalide de 2.2 et la tentative défavorable de 2.3. Le pilote 04 reste bloqué. Les données de test sont exclues.

## Diagnostic complémentaire de la tentative A000002

Le [détail du pilote](../../synthese/p2-attribution/diagnostic.md) associe les paquets aux sondes et explique les deux voies d’attribution. Le diagnostic utilise également la [projection des onze observations](../../export/p2-admission/realizations.csv), produite par `releves_prives.py` depuis la sauvegarde vérifiée. Il compare les indices et les bornes individuelles avec l’export pseudonymisé. Il n’injecte aucune donnée dans le rejeu natif. Les durées et les succès sont recomptés sur les sondes entièrement comprises dans chaque fenêtre.
