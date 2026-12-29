# P3 · Où passe le temps de révocation ?

Analyse exploratoire des campagnes kind à deux nœuds de travail. Aucune nouvelle vague. « 8 » désigne huit réconciliations concurrentes d'un contrôleur. Dans ce montage, la source est contrôlée, le délai de grâce nul, les images partagent des couches et il y a un réplica par digest. L'unité d'incertitude est le bloc de vagues.

## Le verdict change avec la définition de la confirmation

À charge 80, huit travailleurs avancent nettement les premières lectures, réduisent le temps jusqu'à la dernière confirmation et consomment davantage de CPU. **À 10 s, la couverture qui résiste jusqu'à la fin des observations est plus basse.** La direction s'inverse à 20 s.

| 80 digests, première tentative valide | 1 travailleur | 8 travailleurs |
|---|---:|---:|
| Vagues | 9 | 10 |
| Digests | 720 | 800 |
| Première confirmation avant ou à 10 s | 297 | 778 |
| Confirmation retenue à 10 s | 210 | 196 |
| Confirmations décalées au-delà de 10 s | 87 | 582 |
| Retenues à 20 / 30 / 60 s | 447 / 713 / 720 | 589 / 800 / 800 |
| Digests ayant connu une réapparition | 636 | 699 |
| Digests avec réapparition parmi les retards à 10 s | 510 / 510 | 597 / 604 |

Une confirmation requiert l'état révoqué observé, la mise à zéro observée et une série de listes sans Pod couvrant une seconde, espacées de 750 ms au plus entre fins de listes. La première série qualifiante peut être suivie d'un retour. Le verdict final retient la série terminale. Le calcul à 10 s est donc rétrospectif. La réapparition est une présence de Pod après absence dans les listes, potentiellement celle d'un remplaçant. Ces observations ne mesurent ni l'exécution effective du conteneur ni le service du trafic. Une réapparition peut précéder la première confirmation. La coïncidence avec un retard ne suffit pas à lui attribuer le retard.

Les horizons sont relatifs à la publication de chaque digest. Les temps de vague partent de la plus ancienne publication. Les valeurs suivantes comparent 8 moins 1, par bloc de même taille et version. L'intervalle de rang est individuel, exploratoire, sans ajustement pour les nombreuses mesures examinées.

| Médiane des neuf différences à 80 | Estimation | Intervalle de rang |
|---|---:|---:|
| Première confirmation d'un digest de la vague | +0,039 s | −0,723 à +0,219 |
| Tous les digests passés une première fois | −10,230 s | −12,948 à −1,989 |
| Dernière confirmation retenue | −5,865 s | −7,471 à −4,408 |
| Couverture de premier passage à 10 s | +57,5 points | +42,5 à +67,5 |
| Couverture finale à 5 s | −1,25 point | −3,75 à +1,25 |
| Couverture finale à 10 s | −5 points | −10 à −1,25 |
| Couverture finale à 20 s | +12,5 points | +7,5 à +15 |
| CPU contrôleur | +0,950 s | +0,800 à +1,710 |
| Variation relative du CPU | +27,17 % | +18,96 à +51,98 |
| Pic RSS contrôleur échantillonné | +0,813 Mio | +0,602 à +1,293 |

La dernière confirmation avance dans neuf paires sur neuf, la couverture à 10 s recule dans huit avec une égalité. À charge 10, les 400 digests de toutes les concurrences sont couverts à 10 s. Le contraste 8 moins 1 sur la dernière confirmation vaut −0,744 s sur dix paires. L'interaction 80 moins 10 vaut −5,112 s sur neuf blocs communs. Le gain à 80 persiste parmi les sept paires à suivi strict et parmi les cinq paires 2.2 seules, avec la même médiane de −5,865 s. Les cinq paires 2.2 ont aussi −5 points à 10 s. L'estimation sur dix paires incluant les relances donne −5,973 s.

## Distinguer les horloges et les dénominateurs

Les 160 emplacements représentent 165 tentatives principales. L'analyse initiale retient 156 vagues valides, soit 60 en 1.0, 14 en 1.1, 82 en 2.2 et 5 680 digests. Quatre premières tentatives et une reprise sont techniquement invalides à charge 80, avec des relevés kubelet indisponibles. Le lien avec la charge reste plausible. Les quatre remplacements réussis n'entrent que dans la sensibilité `slots`. À 10 s, affecter de zéro à 80 succès à la première vague invalide à un travailleur borne le taux agrégé à 26,25–36,25 %, contre 24,50 % à huit. Ses 21 confirmations observables donneraient 28,875 % à titre diagnostique. Cela ne valide pas cette vague.

Les quatre contrôles distincts totalisent 260 digests, dont 88 confirmés à 10 s et 260 à 30 s. Les comptes à 10 s sont 20/20 à 1 puis 23, 23 et 22 sur 80 à 1, 2 et 4. Ils n'incluent aucun bras à huit. Ils ne complètent aucune paire.

Au total, 1 304, 2 935, 4 748, 5 673 et 5 680 confirmations sont retenues à 5, 10, 20, 30 et 60 s. À 80, aucune des 36 premières vagues exploitables n'est entièrement confirmée à 10 s. Le suivi commun des listes Pods, évaluations et déploiements, de la dernière confirmation à la plus précoce des dernières ouvertures de listes, dure **2,931 à 3,284 s** sur l'horloge monotone. Seulement 129/156 atteignent trois secondes, dont 82/82 en 2.2. La mesure UTC donnerait parfois une autre classe. Les 60 s sont un horizon de classement, sans preuve de maintien pendant 60 s. Les versions ont aussi des fenêtres de fin et une instrumentation différentes. Aucun effet de version ne peut être séparé du calendrier par cette stratification.

## Les compteurs de file et de travail

Du dernier relevé de métriques avant la barrière au dernier relevé, les 156 fenêtres couvrent 2 778,31 s. Elles englobent les traitements périodiques et le suivi. L'observateur peut perturber le système. Les traitements chevauchent les bornes, les deltas comptent les intervalles achevés, y compris ceux commencés auparavant.

* Les séjours en file cumulés valent 67 277,60 s pour 40 678 observations. Le travail vaut 7 119,01 s pour 40 631 observations. Le quotient file / (file + travail) atteint 90,43 % en temps-objet. Les compteurs portent sur des populations légèrement décalées. Cette part ne correspond à aucune fraction démontrée du chemin critique d'une vague.
* À 80, l'attente moyenne groupée passe de 5,138 à 1,916 s, le travail moyen de 90 à 401 ms. Dans les neuf paires, les différences médianes de ces moyennes valent −3,610 s et +308 ms. En 2.2, le rapport travail / (travailleurs × durée de fenêtre) atteint 99,96 % à un travailleur et 99,87 % à huit. Ce temps occupé inclut les appels bloquants.
* Les phases Go totalisent 7 110,60 s de réconciliation instrumentée. L'appel de mise à jour du statut en occupe 78,57 %, la collecte 2,85 %, la vérification 0,00057 % et les autres traitements 18,58 %. Le résidu inclut notamment les actions d'application. La phase instrumentée commence après la lecture initiale de l'objet. Les 40 631 remises en file comprennent le fonctionnement périodique. Il y a 74 erreurs de réconciliation.
* Les 58 051 transports entièrement inclus dans les fenêtres donnent 2 963,67 s cumulées jusqu'aux en-têtes et 1 557,03 s après union des intervalles par vague, soit 56,04 % du temps écoulé. Ces temps recoupent les phases précédentes. Les horloges d'union sont UTC en 1.x et monotones en 2.2. Les durées cumulées utilisent le compteur de transport monotone. Il y a 74 PUT de statut en conflit HTTP 409, totalisant 2,32 s jusqu'aux en-têtes, 274 réponses 404 sur éviction et aucune 429 observée. Le nombre de conflits égale les erreurs vague par vague. À 80 il n'y a **aucun 409**. La charge indirecte des remises en file après conflit reste inconnue.
* Le contrôleur utilise 288,12 s CPU, en moyenne 0,104 cœur sur les fenêtres et au plus 48,875 Mio de RSS échantillonné. Ces mesures n'excluent ni saturation ponctuelle ni pression sur le reste de l'hôte. En 2.2, la différence médiane de CPU du gestionnaire de mesures à 80 est −0,211 s sur cinq paires. Ses fenêtres sont distinctes. CPU, mémoire et attente ne sont pas des composantes temporelles additives.

## Localiser l'attente avant le transport

En 2.2 uniquement, la jointure par réconciliation exige une requête et une réponse applicatives encadrant un unique PUT de statut réussi sur l'horloge monotone. Sur 21 434 triplets, 2 090,19 s (72,08 %) précèdent le transport, 787,09 s (27,14 %) vont jusqu'aux en-têtes et 22,41 s (0,77 %) suivent. Les 229 groupes exclus comprennent les appels aux bornes et 51 conflits dont les intervalles applicatifs totalisent 4,26 s. Les unions de pré-transport et de transport se recouvrent pendant 279,14 s.

| Charge et travailleurs en 2.2 | Triplets | Avant transport, cumul des phases | Avant transport, union / fenêtre | Statut / réconciliation |
|---|---:|---:|---:|---:|
| 10 × 1 | 252 | 1,38 % | 0,14 % | 45,41 % |
| 10 × 8 | 288 | 1,05 % | 0,18 % | 38,64 % |
| 80 × 1 | 1 953 | 27,84 % | 13,55 % | 48,96 % |
| 80 × 8 | 3 146 | 87,62 % | 91,26 % | 88,05 % |

À 80 × 8, un appel de statut est en cours pendant 95,94 % de la fenêtre. Cette activité continue peut ralentir les réconciliations suivantes. Elle ne démontre ni une saturation du serveur Kubernetes, ni celle du limiteur client. Le pré-transport inclut entre autres préparation, ordonnanceur, traitement local et attente éventuelle de jetons. Sa fraction attribuable au limiteur est bornée entre zéro et la totalité du pré-transport mesuré pour ces PUT. Le compteur dédié est absent. Le journal contient 583 lignes d'annulation d'attente du limiteur. Au pas d'une seconde, aucune n'est entièrement dans la fenêtre et 323 chevauchent une borne. Une annulation en fin d'essai ne chiffre pas l'attente pendant la vague.

La chronologie par digest raconte une autre partie du phénomène. Sur les 5 680 trajectoires ordonnées, le délai cumulé publication → confirmation se partage entre avant la première lecture révoquée (34,94 %), jusqu'à la mise à zéro observée (3,03 %) puis jusqu'à la confirmation retenue (62,03 %). Cette dernière phase passe de 36,10 % à 79,03 % à charge 80 entre un et huit travailleurs. La moyenne par vague de la première lecture avance de 8,060 s en médiane appariée, celle de la confirmation de seulement 1,287 s. Les sondages et remplacements influencent ces délais. Parmi 3 060 trajectoires 2.2, 2 829 lient le premier GET révoqué au PATCH réussi du même objet et de la même réconciliation. Du GET achevé aux en-têtes PATCH, la fraction du délai cumulé de ces seuls cas est 0,38 %. Les 231 autres restent sans attribution. L'appel de statut est postérieur à l'action dans le chemin de transition du contrôleur.

## Décision de ne pas répliquer la grille

La réanalyse suffit pour réfuter une amélioration uniforme. Le mécanisme du délai avant transport demeure indéterminé. Un [diagnostic conditionnel limité à quatre blocs](../PLAN.md) est réservé à cette question. Aucun changement de débit, de nombre de requêtes ou du contrôleur n’est retenu sans mesure du limiteur et des temps de préparation. Une variante future devrait préserver les transitions, la confirmation à 10 s et la visibilité des reprises.

## Rejeu et provenance

Depuis ce dossier, avec Python standard et une destination inexistante.

```sh
python3 -I -B tests.py
python3 -I -B rejouer.py LECTURE_3 DEST
diff -qr resultats DEST
```

Le rejeu public vérifie les empreintes des trois entrées, la couverture et les compteurs communs de `mesures.csv`, de `evidence/waves.csv` et de l'archive de référence 2.2 de la livraison 3.0. Les contrôles et les tentatives invalides sont lus dans cette archive. Les dénominateurs comptent les occurrences de digests dans les vagues, sans supposer que les mêmes digests réutilisés sont indépendants.

* [Cellules](resultats/cellules.csv) agrège les durées, ratios de sommes et médianes de vagues. Les suffixes `_pct` sont des pourcentages, `_pp` des points de pourcentage. Les temps sont en secondes et les RSS en Mio. Les champs absents restent vides.
* [Blocs](resultats/blocs.csv) donne les différences 8 moins 1 et les interactions 80 moins 10. Les trois différences `sum_*_s` sont divisées par la taille avant comparaison. [Contrastes](resultats/contrastes.csv) donne les médianes et intervalles bilatéraux par statistiques d'ordre couvrant au moins 95 % sous indépendance des blocs et médiane commune. À neuf paires, les rangs 2 et 8 couvrent 96,09 % dans le cas continu. Aucun intervalle fini à moins de six paires. [Censure](resultats/censure.csv) conserve les dénominateurs initiaux à 80.
* Le rejeu des événements requiert les journaux privés. La commande réservée au détenteur est `python3 -I -B extraire.py LECTURE_3 BASELINE CONTINUATION_22 PROJECTION.csv`, puis `cmp mesures.csv PROJECTION.csv`. Le script recalcule les deltas de métriques, le premier passage des listes de Pods et les jointures temporelles. Il s'appuie sur les reçus de rejeu pour les repères d'état, de mise à zéro et de confirmation terminale. Les empreintes des entrées 2.2 sont vérifiées dans le registre des preuves. En 1.x, les empreintes de trace et reçu sont contrôlées mais les transports historiques ne sont pas couverts par ce même registre. Leur empreinte est calculée lors de cette extraction. La projection publique ne permet pas de réauthentifier seule ces événements.

