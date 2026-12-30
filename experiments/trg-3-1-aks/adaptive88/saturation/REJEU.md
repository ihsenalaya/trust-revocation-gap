# Adaptive88B sous contrainte de débit

La famille `adaptive88b-saturation-v1` compare le même binaire avec une ou quatre réconciliations. Elle reste hors des 420 essais et des contrôles historiques. Cette note décrit la collecte et son contrôle. Elle ne contient aucune mesure issue de tests logiciels dans les résultats expérimentaux.

## Question et périmètre

Les deux expériences [s120](../aks/s120-gaps.csv) et [s180](../aks/s180-gaps.csv) précédentes montrent de nombreux dépassements sous un délai supplémentaire de 1 s par GET. Pour A88, aucun dépassement de ces deux bras ne comporte de réconciliation intermédiaire sans appel à la source. Le [correctif du cache](../window/REJEU.md) ne libère donc pas à lui seul un travailleur qui attend une requête synchrone.

Avec un travailleur et un service d'au moins une seconde par lecture, douze cibles ne peuvent toutes obtenir une lecture dans chaque intervalle de 6 ou 9 s. Avec quatre travailleurs, soutenir 120 puis 180 GET/min impose que l'occupation moyenne par lecture reste au plus à 2 s puis à 1,333 s, en incluant le travail des passages sans GET. Ce sont des conditions nécessaires. La contention, le plafond de débit et les priorités peuvent encore provoquer des retards individuels.

L'expérience teste l'effet conjoint de la concurrence permise et des interactions avec le limiteur commun. La hausse de concurrence peut augmenter le débit **réalisé**. Un plafond identique ne garantit aucune égalité du nombre de lectures.

## Conditions des deux paires

| Bloc | Budget de la source | Ordre des limites de concurrence | Rangs des objets HC | Stimulus | Décalage de départ | τ |
|---|---|---|---|---|---|---|
| s120 | 120 GET/min | 1 puis 4 | 31 et 32 | p5v3-120-29 | 762 ms | 9 s |
| s180 | 180 GET/min | 4 puis 1 | 33 et 34 | p5v3-180-06 | 1 614 ms | 6 s |

Les rangs sont des suffixes de ressources et non des identifiants historiques d'acquisition. Le registre conserve le bras source et sa configuration à un travailleur. Les champs `workers`, `operator_flags` et le premier événement du répartiteur identifient la concurrence de la variante réellement exécutée.

Chaque bras reprend la séquence de douze retraits signés, quatre par priorité, et le même ordre de changements par budget. La période de mesure est de 72 s. Le serveur ajoute 1 s à chaque GET dont le début se trouve dans cette fenêtre. Les POST de retrait, les requêtes de préparation et les lectures postérieures à la fenêtre sont exclus de ce délai. Un appel engagé avant la fin est achevé et journalisé. Le processus, la clé de signature et les objets d'évaluation sont propres au bras. Les douze Deployments HC sont conservés avec contrôle d'identité.

Le [plan de la variante](layout.py) fixe les deux bras, les deux charges, les seuils et l'ordre. Seule la concurrence peut différer au sein d'une paire. Les périodes High, Medium et Low restent celles d'Adaptive88B. Le même plafond, les mêmes API et le même budget Kubernetes de 20 QPS avec réserve instantanée de 30 requêtes sont utilisés. L'unité de comparaison est la paire entière, une par budget. Il n'y a pas de puissance ou de précision statistique démontrée.

## Imposition et audit du débit

1. Le [patch](saturation.patch) applique à la source un limiteur Go partagé entre toutes les réconciliations du processus et toutes les priorités. [Son activation](saturation.go) est limitée au profil de laboratoire Adaptive à douze cibles. Le plan du répartiteur demeure en mode natif. Le délai minimal entre deux autorisations est l'arrondi supérieur de 60 s divisé par le budget. Il vaut 500 000 000 ns ou 333 333 334 ns. La première autorisation est elle aussi décalée. Aucune réserve initiale ni crédit pour des lectures manquées.
2. Le journal Go distingue l'autorisation monotone depuis la création du limiteur, le début logique de la requête, puis la réception des en-têtes. Les événements du répartiteur sont écrits sous verrou. Le verrou ne porte pas sur le traitement HTTP. À l'arrêt, les tâches d'audit déjà distribuées peuvent s'achever sous leur délai de 10 s. Le répartiteur ne lance plus de nouveau travail après l'annulation. Le délai de terminaison du collecteur reste à 12 s.
3. Le [serveur de la source](trial.py) contrôle, dès réception, toutes les fenêtres glissantes semi-ouvertes de 60 et 72 s, préparation et fin comprises. Il refuse un dépassement sans retarder les arrivées pour les faire sortir de la fenêtre. Un tel incident empêche d'accepter le lot. Les maxima sont 120 et 144, ou 180 et 216. Un dépassement de fraîcheur τ sur une acquisition valide est au contraire un résultat scientifique défavorable conservé.
4. Le [rejeu indépendant](parallel.py) contrôle les premiers départs, les intervalles entre autorisations et les fenêtres glissantes de départs et d'arrivées observés. Il associe chaque distribution à sa cible et à une opération de collecte distincte. Il accepte les fins dans un autre ordre, interdit deux tâches simultanées pour le même artefact, contrôle le nombre de tâches en vol et requiert leur fermeture. Les 481 lectures à 250 ms, la limite de 5 ms sur la paire, les signatures et les deux copies restent obligatoires.
5. Le compteur de collecte est incrémenté avant l'attente de débit de la source. Une opération en vol peut donc déplacer une lecture entre les deux bords temporels. Le compteur, les GET sur la source pendant 72 s, les GET entre relevés et les appels Kubernetes sont publiés séparément. La présence d'un GET Kubernetes du sélecteur d'injection de panne avec HTTP 404 est séparée des autres erreurs par [tails.py](tails.py) et [projection.py](projection.py).

Le plafond porte sur un processus par bras. Il ne couvre ni les requêtes Kubernetes ni le trafic d'autres processus. Les maxima glissants sont vérifiés sur la trace entière. `peak_jobs_72s` est le maximum de tâches vues en vol à un départ dans la fenêtre et `peak_source_active_72s` le nombre maximal de traitements HTTP simultanés observés dans la fenêtre. Quatre réconciliations autorisées ne signifient pas quatre GET simultanés. La décomposition d'attente par occupation sérielle n'est pas appliquée au bras à quatre travailleurs.

## Reproduction du logiciel

Depuis ce dossier, sous Linux amd64, Python 3.10+ et Go 1.27.5, exécuter les commandes suivantes. Le constructeur réutilise les entrées épinglées du parent 19d3b7bb60a951c29bf20e89963715da3588b602, la couche HC et les deux correctifs antérieurs dans une copie temporaire. Il n'écrit aucun fichier dans les dossiers des acquisitions.

```bash
set -euo pipefail
sha256sum --quiet -c SHA256SUMS
python3 -I -B test_render.py -v
python3 -I -B test_parallel.py -v
python3 -I -B build.py
```

Le [reçu local](LOCAL_TESTS.txt) documente la compilation et les contrôles logiciels. Le [Dockerfile](Dockerfile) reprend les mêmes entrées et exige le même SHA-256. Dans le contexte de construction précédent, conserver les sources requises par le [Dockerfile parent](../window/Dockerfile) et ajouter les quatre fichiers `adaptive88/saturation/{Dockerfile,saturation.patch,saturation.go,saturation_test.go}`.

## Acquisition privée et export

[render.ps1](render.ps1) expose `New-A88SManifest` et `Test-A88SReplicaPair`. Le rendu demande le Pod précédent terminé, le bloc, la tentative, le nœud, le registre, le digest et la révision. Il produit les 24 évaluations et les autorisations bornées dans `trg31-hc-a`, puis les objets du collecteur dans `trg-q1`. Une seule paire à la fois, sans autre acquisition. Les deux copies privées portent le préfixe `a88/a88s-<bloc>-<NN>/`. Les programmes ne modifient pas les résultats précédents. [cleanup.py](cleanup.py) ne génère les commandes de retrait des objets temporaires qu'après vérification de la paire, avec contrôles d'identité et préconditions UID et resourceVersion.

Les lecteurs reçoivent sur l'entrée standard une liste JSON de deux dictionnaires, un par copie téléchargée indépendamment, clés relatives au préfixe et valeurs en Base64 des octets originaux. Les chemins ci-dessous représentent des fichiers privés hors dépôt. La sortie détaillée est à contrôler avant tout partage.

```bash
set -euo pipefail
python3 -I -B review.py "$bloc" "$tentative" "$digest" "$revision" < "$copies" > "$verifie"
python3 -I -B table.py "$verifie" > "$table"
python3 -I -B tails.py "$bloc" "$tentative" "$digest" "$revision" < "$copies" | python3 -I -B projection.py "$table"
```

Le tableau comporte une ligne par priorité et par bras. Les nombres globaux par bras sont inscrits une seule fois sur la ligne High. Les cases vides ne valent pas zéro. Les dépassements portent sur les intervalles fermés entre fins de lectures corroborées, avec les deux bords disponibles. Une fin non démontrée demeure séparée. Les bornes de détection sont des intervalles de mesure et non des intervalles de confiance. La consommation CPU correspond à la différence de temps CPU du processus et la mémoire à deux instantanés. La congestion au sein d'un travailleur, la durée de traitement d'une requête et la durée du contrôle de confiance sont des phénomènes distincts.
