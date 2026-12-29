# P1/P4 · Que prouvent les 66 verdicts défavorables ?

**Aucune des 100 observations historiques ne contient de test de service.** Le nombre de remplaçants capables de répondre après révocation est inconnu. L’audit retrouve 65 essais avec un processus de remplacement après l’état révoqué et un autre avec un remplaçant seulement visible dans l’API. Il réfute l’extinction dès l’acquittement de l’éviction et la permanence de la première absence API. Il ne démontre ni service utile après révocation, ni extinction des capacités.

## Recompter sans prendre le verdict pour une mesure d’activité

Les 91 121 événements des 100 tentatives retenues ont été relus avec les transports du contrôleur et, pour 2.2, les journaux d’état. Les deux répliques initiales constituent une seule unité expérimentale. Le profil de grâce zéro est séparé entre courts et longs. Les trois tentatives invalides remplacées, les pilotes et les répétitions ciblées ne s’ajoutent pas à cette population.

| Série | n | failed | Autre UID dans au moins un plan | Autre UID vu par API | Running et Ready | CRI et Linux |
|---|---:|---:|---:|---:|---:|---:|
| P4 default | 30 | 26 | 26 | 26 | 26 | 26 |
| P4 grace0 | 30 | 11 | 17 | 15 | 0 | 11 |
| P4 sigterm | 30 | 24 | 24 | 24 | 24 | 23 |
| P1 grace0 long | 10 | 5 | 7 | 5 | 0 | 5 |
| Total | 100 | 66 | 74 | 70 | 50 | 65 |

Les traces distinguent 49 remplaçants visibles Running et sous Linux, 16 visibles au runtime sans Running observé et un cas Running sans liaison Linux. Quatre des 16 n’apparaissent dans aucune liste API conservée. Huit autres essais, classés `ok`, voient un UID supplémentaire qui reste Pending dans les prélèvements. Ces résultats expliquent pourquoi la seule comparaison d’UID diffère du verdict.

Dans `src/p14_live.py`, la méthode `analyze` construit la population à partir des entrées en cours d’exécution selon chaque observateur. Dans `src/p14_trial.py`, la réduction donne priorité à `failed` en cas de réapparition ou d’action différente de l’éviction. Ici les 100 premières observations révoquées portent l’action evict. Les 66 résultats correspondent à un remplaçant actif dans au moins une vue. La censure de fin globale reste une variable indépendante. Les 12 censures portent sur sigterm, dont B20 et B22. Les sondes anciennes n’enregistrent ni consommation CPU des processus, ni réponse HTTP. Une absence entre deux sondages à 250 ms ne constitue pas un suivi continu.

## Trois contre-épreuves

1. **Acquittement et effet.** Les 100 essais montrent un PATCH réussi avant les premières évictions, puis les valeurs désirées nulles du Deployment et du ReplicaSet. Au total, 117 PATCH renvoient 200. Pour les deux premières demandes d’éviction, 75 essais ont deux réponses 201 et 25 ont une 201 puis une 404. Avec les demandes ultérieures, on compte 201 réponses 201 et 25 réponses 404 vers les noms initiaux. Douze autres POST 201 ciblent un nom de remplaçant. Dans les 12 cas, le premier relevé Running et le premier Ready de cette instance suivent le 201. Linux en confirme 11 après la réponse. La correspondance nom–UID est unique dans les échantillons, mais l’objet d’éviction envoyé ne contient pas de précondition UID. La première observation n’est pas nécessairement la création.
2. **Disparition et retour.** Les 65 remplaçants sous Linux sont encore vus après le dernier POST, la constatation de deux consignes à zéro et la borne haute de l’état révoqué. Sur l’ensemble des 100 essais, 39 sont vus après confirmation API et 23 après confirmation CRI. Tous les remplaçants observés Running sont déjà marqués pour suppression, y compris les 50 observés Ready. Sous sigterm, les 24 remplaçants Running sont observés après la première confirmation API. Dans B02, B03 et B12, le dernier relevé API reste Running. La stabilisation admise pendant une seconde ne garantit donc pas l’absence ultérieure.
3. **Conflit et remplacement.** Les transports depuis la publication contiennent 994 réponses 200 et 24 réponses 409 de mise à jour du statut, réparties pour ces dernières sur 22 essais. Parmi les 66 défavorables, 47 n’ont aucun conflit observé. Trois essais favorables ont un conflit. Sur les 19 défavorables avec conflit, 18 montrent déjà le nouvel UID avant le premier 409. Dans B02, la première liste qui le contient est postérieure, sans date de création précise. Le conflit n’est ni nécessaire ni suffisant dans ces observations.

Les 20 conflits de 2.2 concernent 18 essais principaux. Sur les 16 défavorables, le remplaçant est déjà vu avant le premier conflit. Les deux autres sont favorables. Chaque conflit réutilise un RV de demande d’une écriture précédente réussie pour le même assessment. Quatorze sont liés à une nouvelle décision et six n’ont pas de décision dans leur réconciliation. Pour les 50 essais, le premier GET révoqué retrouve un RV écrit par un PUT réussi. Dans quatre cas cette écriture appartient à la réconciliation portant la décision, dans les 46 autres il s’agit d’une réécriture sans nouvelle décision. Les 33 conflits de l’audit 3.0 incluent en plus les 31 essais complémentaires de 2.2. Les quatre conflits de la strate 1.x n’ont pas la même preuve de filiation.

## B20 et B22

Les dates sont en secondes depuis la publication bornée. Le calcul de l’ordre annule une seule fois l’origine commune. Deux intervalles relatifs affichés peuvent se chevaucher alors que les invocations sont ordonnées.

* **B20.** Le Deployment et le ReplicaSet sont vus à zéro entre 3,189 et 3,236 s. Un nouvel UID apparaît Pending entre 3,199 et 3,236 s, avant le PUT 409 entre 3,332 et 3,363 s. Le conflit réutilise le RV d’entrée d’une réécriture et ne porte pas de nouvelle décision. Les deux évictions visent les noms initiaux. Le remplaçant est observé sous Linux sur au moins 29,658 s. La dernière présence est encore 30,470 à 30,518 s après confirmation CRI. Les trois négatifs finaux couvrent au maximum 0,502 s. Fin globale censurée.
* **B22.** Le nouvel UID apparaît Pending avec suppression demandée entre 3,159 et 3,191 s. Une deuxième réconciliation réutilise le RV d’entrée de la première décision. Elle demande à nouveau zéro réplique, puis trois évictions. Celle visant le nom du remplaçant reçoit 201 entre 3,228 et 3,246 s avant le PUT 409. Une seule lecture API le montre Running et Ready entre 5,659 et 5,670 s. Aucun lien CRI ou Linux n’est établi. Quatre flux sur cinq atteignent l’horizon, le flux API reste hors critère. Fin globale censurée pour un motif différent de B20.

## Contrat et portée

Le fichier `model/FORMAL_MODEL.md`, §3, borne la détection sous conditions de disponibilité et de cadence. Il ne borne pas la fin de toute capacité. La série expérimentale P1 n’est pas le théorème du même nom. Dans `operator/internal/enforcement/actions.go`, lignes 159–196, le commentaire vise l’absence de Pod Running. La méthode `evict` liste les Pods avant le PATCH, puis demande l’éviction des noms déjà listés. Elle tolère NotFound. Elle n’attend ni le passage du ReplicaSet à zéro ni la disparition de tous les processus. Dans `artifacttrustassessment_controller.go`, lignes 308–340, l’action précède la mise à jour du statut et une erreur d’action peut laisser une trace de l’action tentée. Un 409 ultérieur n’annule pas une demande déjà émise. Les deux fichiers Go de production sont identiques à ceux de la copie de mesure avant surcouche.

Une fenêtre de concurrence entre contrôleurs est compatible avec les faits. L’instant de création par le ReplicaSet et son motif ne sont pas prouvés par ces lectures. Le POST n’ayant pas de précondition UID et les opérations n’étant pas instrumentées au niveau du serveur dans l’historique, aucune correction causale du contrôleur n’est présentée.

Le contrôle négatif isolé du validateur de résumé `src/outcome.py::_p14` accepte aussi une étiquette failed substituée aux 14 ok de 2.2, car un état borné satisfait sa condition alternative. Le constat a été reproduit sur des copies en mémoire et sur 14 jeux réduits. Le rejeu complet recalcule le verdict et `src/runner.py` vérifie l’égalité avec le résumé. Cette faiblesse du résumé pris seul ne modifie aucun des 66 verdicts.

## Rejeu

Les tableaux ne contiennent ni noms de Pods, ni UID, ni adresses. Les numéros de réconciliation sont locaux à chaque essai. [Essais](resultats/essais.csv) · [Chronologies ciblées](resultats/chronologies.json) · [Synthèse](resultats/synthese.json) · [Plan prospectif et instrumentation](PLAN.md).

Depuis ce répertoire, `V3` désigne la livraison 3.0 décompressée. Les destinations doivent être neuves. La troisième commande exige la référence 2.2 intégrée à 3.0.

~~~sh
python3 -I -B audit.py "$V3" "$SORTIE"
diff -qr resultats "$SORTIE"
python3 -I -B weak.py "$V3"
python3 -I -B test_p14.py
~~~

La reconstruction facultative de [la projection](traces.json) nécessite les deux répertoires privés de campagne contenant raw et logs, respectivement la référence historique et la continuation 2.2. La projection conserve les empreintes des fichiers sources, les intervalles en nanosecondes relativement à la borne basse de publication et la largeur de cette origine. Elle ne contient pas les journaux complets.

~~~sh
python3 -I -B audit.py "$V3" "$PROJECTION" --base "$BASE" --continuation "$SUITE22"
cmp traces.json "$PROJECTION"
~~~
