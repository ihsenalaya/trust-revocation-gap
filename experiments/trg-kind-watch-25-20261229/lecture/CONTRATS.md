# Contrat de reprise TRG 2.5-kind

## Ascendance

Le [lot parent](reference/controle-trg-kind-cilium-24.zip) correspond au commit `72a48682d18a8c56e6f6bb75b0a68f5eb91cd4c5`. Son protocole d’acquisition 2.4 a l’empreinte `2fd05c481bd178bfac200991c5d4d2dbd5d70f70d259ca8aeefeea6895600f87`. Son journal privé de 1 304 lignes et 897 866 octets donne `be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226`. Les deux journaux 2.5 reprennent chacun ce préfixe exact. Seul leur suffixe est éligible. Chaque clé inclut le contrat, la phase, le rôle, l’identifiant du plan et celui de la tentative. Les alias publics ont une portée locale.

| Phase | Gel du protocole en UTC | SHA-256 |
|---|---|---|
| [Instrument](phase/instrument/protocol.yaml) | 29 décembre 2026 à 16 h 08 min 23 s | `279281fa920adcaa617df0f463047829d4be55bccfcf702e34126ff5da2062c0` |
| [Acquisition](phase/acquisition/protocol.yaml) | 29 décembre 2026 à 16 h 18 min 55 s | `a64ff735b0e19d05f5fb336a542ac5acad5503c2163419f211b333e0ff6fab01` |

Les avenants [instrument](phase/instrument/plans/amendment-2.5.json) et [acquisition](phase/acquisition/plans/amendment-2.5.json) fixent le périmètre et les limites. Le [reçu préalable](phase/acquisition/plans/qualified-instrument.json) lie le second gel au premier journal, aux deux diagnostics, aux observations instrumentales, à la série de rejets et aux vérifications de continuité. Les [diffs instrument](diff/instrument.patch) et [acquisition](diff/acquisition.patch) sont contrôlés depuis les sources parentes. Le contrôleur TRG, la source, le traitement des verdicts Cilium et les scénarios sont inchangés. Les suffixes 24 conservés dans certains noms de fichiers correspondent aux interfaces héritées.

## Fin de surveillance

Le problème de 2.4 survient quand le signal arrive après l’horodatage de fin d’un segment et avant le prochain test de la boucle, notamment lors de l’écriture durable. [resource_watch](phase/acquisition/continuation/src/p2_live.py) prend désormais la décision de démarrer le segment final au début de l’itération. Le [coordinateur](phase/acquisition/continuation/src/watch25.py) fixe en UTC la borne commune après l’observation finale et, pour une quarantaine, après retrait et récupération. Il enregistre le repère du signal avant de réveiller les travailleurs. Le seul segment final valide commence lorsque le travailleur a déjà reçu ce signal.

Les huit flux sont NetworkPolicy, CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy, Pods, Deployments, ReplicaSets, ArtifactTrustAssessment et CiliumEndpoints. Chaque flux démarre à la version de sa liste initiale. La version d’événement ou de signet est opaque. La reprise utilise sa valeur exacte sans calcul arithmétique. Le flux conserve les événements et les segments dans l’ordre. Le vérificateur rejette les séquences discontinues, erreurs de lecture, versions expirées, doublons d’événements, fins manquantes, archives tronquées, erreurs d’écriture et dépassements de délai. Il ne reconstitue pas les événements manquants.

- Durée demandée au serveur de 4 s, délai de socket de 8 s, segment admissible de 4 à 12 s en temps monotone. Concordance de durée UTC à 5 ms près.
- Borne finale stricte. Pour chaque surveillance, un segment normal commence à la notification ou après elle. Sa fin doit dépasser la borne commune. Aucune tolérance de 5 ms n’est appliquée à cette couverture.
- Écriture de chaque segment avec vidage et synchronisation disque. Les neuf tâches, huit surveillances et l’observateur, doivent se terminer dans les 30 s suivant le signal. Une exception de tâche ou une échéance dépassée interdit la qualification. Le contexte de l’exécuteur attend la sortie des travailleurs avant nettoyage.
- Les flux sont relus après synchronisation, les empreintes des fichiers enregistrées dans la preuve et confrontées au [rejeu privé](phase/acquisition/continuation/src/p2_replay.py). La projection [publique](analyse/segments25.py) revérifie les séquences, versions, événements, bornes et jointures. Les empreintes des fichiers privés sont inscrites dans l’index de pièces, sans rendre les fichiers eux-mêmes publics.

Un watch ordonné et des empreintes concordantes établissent une continuité selon ce contrat. Ils ne certifient pas l’exhaustivité des événements que le serveur lui-même aurait omis de fournir.

## Validation et mesures

Les [diagnostics](diagnostic/README.md) utilisent des espaces de noms éphémères, des objets actifs, des règles à sélection vide et du trafic HTTP. Les flux CNP et CCNP restent surveillés sans créer de politique globale. La coupure contrôlée ferme seulement un client de lecture. L’évaluation de confiance et la quarantaine réelles sont observées dans le contrôle TRG séparé. Le premier diagnostic D01 reste refusé. D02 vérifie cinq réponses initiales par scénario. [Signaux](export/d02/signaux.csv) et [contrôles négatifs](export/d02/resume.json).

Une préqualification distincte par phase vérifie 481 lectures à 250 ms sur 120 s. Pour chaque lecture, l'offset est compris entre UTC moins monotone après et UTC moins monotone avant. L’amplitude est le maximum des bornes hautes moins le minimum des bornes basses. Limite de 5 000 000 ns. Le contrôle par tentative reste indépendant.

Le pilote 01 exige une quarantaine inter-nœuds confirmée et restaurée. Le 04 exige un témoin intra-nœud sans révocation, cinq transmissions appariées et aucun rejet. Les deux doivent être qualifiés dans la même phase. Les 40 emplacements principaux sont immuables, ordonnés en dix blocs, graine 20261227. Les positions des pilotes et du contrôle instrumental ne s’ajoutent pas aux 40.

TRG traite la révocation signée et réalise la quarantaine. Le contrat maintient quatre flux HTTP IPv4/TCP vers le port 8080, cinq succès initiaux, période de 250 ms, délai de 180 ms, écart maximal de 500 ms et suivi de 60 s. Une perte attribuée exige cinq rejets consécutifs sur des événements distincts. La chaîne relie UID et cycle du Pod, CEP et propriétaire, attachement CNI, identité et état de l’agent local, POST de la politique, UID, version, sélecteur, réalisation et deux directions de même origine. Une origine concurrente interdit l’attribution. Deux échantillons adjacents compatibles doivent encadrer le paquet avec 5 ms de marge de chaque côté et au plus 20 s de largeur extérieure.

La télémétrie doit porter la preuve d’origine pour une attribution directe. La classe indirecte exige une chaîne indépendante complète et unique. Une perte de joignabilité seule reste indéterminée. Le retrait est conditionné par l’UID et la version de la règle. La restauration exige cinq succès par flux dans les 15 s suivantes.

Les issues `ok`, `failed` et `censored` sont terminales. Seuls les incidents techniques documentés `invalid` peuvent donner lieu à une reprise liée par `retry_of`. La tranche maximale reste de 12 h avec 480 s de réserve. Arrêt sous 1 200 Mio sur C ou 2 000 Mio de mémoire disponible. Sauvegardes privées vérifiées après qualification et par bloc. La fermeture exige une vérification fraîche, les reçus de sauvegarde et l’identité exclusive de la cible.

## Incident technique du bloc 7

Une exception JSONDecodeError a interrompu la lecture simultanée des sorties des trois Pods à la ligne 160 de `p2_live.py`, après le déclenchement et le retrait. Le collecteur décode toutes les réponses avant de rendre le dictionnaire au code de persistance. Il n’a donc enregistré aucun des trois journaux HTTP. Le contenu exact de la ligne fautive et le rôle concerné sont inconnus. La source et les huit fichiers de surveillance partiels ne remplacent ni les sondes ni la preuve de jointure. Aucun verdict ou délai scientifique n’est imputé.

Le [reçu](checks/incident-27.json) et l’[index séparé](checks/incident-27-index.json) rattachent l’incident aux pièces conservées. Les sept temps de l’index sont en nanosecondes depuis la borne basse du déclenchement. Ils désignent les deux bornes de celui-ci, la lecture après exposition, les deux bornes du retrait, la borne d’arrêt et la notification. Ces données ne suffisent pas à certifier la restauration. Le lecteur refuse de convertir cette absence de résultat en un succès ou un échec scientifique. Il exige l’identité précise de l’incident, la séquence, le préfixe, l’absence des pièces qui permettraient un verdict et la concordance avec les empreintes des fichiers préservés.

La fonction de sauvegarde du lanceur natif exige une dernière ligne `replayed`. Après une ligne `incident`, la reprise passe par une sauvegarde séparée des 706 fichiers et le contrôle de ses empreintes. L’[orchestration externe](diff/reprise.patch), [épinglée avant la reprise](checks/reprise-27.sha256), conserve les contrôles de session, les verrous, l’admission d’horloge et la relecture des deux pilotes déjà clos. Elle délègue le seul créneau 27 au [lanceur natif](analyse/resume27.py) avec le lien de reprise imposé. La fonction de sauvegarde normale reprend sur une tentative effectivement rejouée. Les protocoles, le collecteur, les règles de verdict et les fichiers gelés restent inchangés.
