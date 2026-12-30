# AKS · Bilan du plan réduit

**88/88 unités vérifiées dans le [registre public](couverture.csv).** Les statuts et empreintes des CSV concordent. Les preuves brutes sont privées. Ce calcul relit les exports issus du rejeu et ne vérifie pas à nouveau les signatures. Le périmètre ne comprend ni les contrôles complémentaires ni les variantes correctives hors plan.

## P1 et P4 · Remplacements et confirmations

Les [28 essais](p14.csv) comprennent dix suivis longs et six triplets courts. Chaque colonne temporelle donne les bornes de la médiane des confirmations observées depuis la publication signée, en secondes, puis le nombre mesuré sur le total. Ces bornes décrivent l’incertitude de mesure. Chaque triplet forme un bloc.

| Profil | Essais | Favorables | Défavorables | Censurés | Avec remplacement | Suivi strict | API (s) | CRI (s) | Linux (s) |
|---|---|---|---|---|---|---|---|---|---|
| P1 long grace0 | 10 | 4 | 6 | 0 | 6 | 10 | [1,953 / 1,971] (10/10) | [5,022 / 5,046] (10/10) | [4,988 / 5,001] (10/10) |
| P4 default | 6 | 5 | 1 | 0 | 1 | 6 | [32,323 / 32,339] (6/6) | [32,208 / 32,232] (6/6) | [32,091 / 32,105] (6/6) |
| P4 grace0 | 6 | 5 | 1 | 0 | 1 | 6 | [2,083 / 2,098] (6/6) | [4,476 / 4,500] (6/6) | [4,294 / 4,307] (6/6) |
| P4 sigterm | 6 | 5 | 1 | 0 | 1 | 6 | [2,562 / 2,579] (6/6) | [2,314 / 2,339] (6/6) | [2,326 / 2,339] (6/6) |

Un suivi strict peut relever un remplacement. Le verdict défavorable couvre aussi les retours ou une action inattendue. La présence Linux ne suffit pas à prouver le maintien d’un service utile.

## P2 · Connexions HTTP neuves

Les [huit essais](p2.csv) couvrent deux blocs. Les trois contrôles simultanés sont le témoin et la santé locale des deux serveurs. La confirmation correspond au cinquième échec de la séquence depuis le signal. Les fractions de requêtes servent à décrire le trafic.

| Bras | Placement | Essais | Favorables | Défavorables | Censurés | Succès cible | Succès après règle | Essais avec 3 contrôles intacts | Confirmation (s) | Restaurés / mesurés |
|---|---|---|---|---|---|---|---|---|---|---|
| Quarantaine | intra | 3 | 3 | 0 | 0 | 8/717 | 0/706 | 3 | [1,927 / 1,931] (3/3) | 3/3 |
| Quarantaine | inter | 3 | 3 | 0 | 0 | 7/717 | 0/707 | 3 | [2,174 / 2,178] (3/3) | 3/3 |
| Témoin | intra | 1 | 1 | 0 | 0 | 240/240 | — | 1 | — | — |
| Témoin | inter | 1 | 1 | 0 | 0 | 240/240 | — | 1 | — | — |

**Attribution réseau indéterminée pour les six quarantaines.** La perte de joignabilité HTTP et la restauration se mesurent indépendamment. Le relevé de politique et les sondes ne prouvent pas quelle règle a rejeté un paquet. Une attribution de refus ne s’applique pas aux deux témoins.

## P3 · Convergence des vagues et validité des baux

Les [32 vagues](p3.csv) sont regroupées par taille, concurrence et version. Le nombre de réconciliations concurrentes ne change pas le nombre de nœuds. Les cibles partagent une vague et une file. Les horizons comptent les confirmations par cible depuis sa signature. La médiane de convergence part de la première signature de la vague et porte sur les vagues pour lesquelles toutes les confirmations existent.

| Taille | Concurrence | Strate | Vagues | Censurées | 5 s | 10 s | 30 s | 60 s | Convergence (s) | Baux au départ | Canaux appliqués à la fin |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 10 | 1 | v2 | 2 | 0 | 14/20 | 20/20 | 20/20 | 20/20 | 6,766 (2/2) | 20/20 | 20/20 |
| 10 | 2 | v2 | 2 | 0 | 12/20 | 20/20 | 20/20 | 20/20 | 6,644 (2/2) | 20/20 | 20/20 |
| 10 | 4 | v2 | 2 | 0 | 13/20 | 20/20 | 20/20 | 20/20 | 7,287 (2/2) | 20/20 | 20/20 |
| 10 | 8 | v2 | 2 | 0 | 15/20 | 20/20 | 20/20 | 20/20 | 9,064 (2/2) | 20/20 | 20/20 |
| 20 | 1 | v2 | 2 | 0 | 12/40 | 28/40 | 40/40 | 40/40 | 13,399 (2/2) | 40/40 | 40/40 |
| 20 | 2 | v2 | 2 | 0 | 12/40 | 28/40 | 40/40 | 40/40 | 13,142 (2/2) | 40/40 | 40/40 |
| 20 | 4 | v2 | 2 | 0 | 8/40 | 24/40 | 40/40 | 40/40 | 13,050 (2/2) | 40/40 | 40/40 |
| 20 | 8 | v2 | 2 | 0 | 9/40 | 30/40 | 40/40 | 40/40 | 14,528 (2/2) | 40/40 | 40/40 |
| 40 | 1 | v2 | 1 | 0 | 6/40 | 14/40 | 40/40 | 40/40 | 25,267 (1/1) | 40/40 | 40/40 |
| 40 | 1 | v1 | 1 | 0 | 6/40 | 14/40 | 40/40 | 40/40 | 26,278 (1/1) | — | 40/40 |
| 40 | 2 | v2 | 2 | 0 | 12/80 | 28/80 | 80/80 | 80/80 | 25,412 (2/2) | 80/80 | 80/80 |
| 40 | 4 | v2 | 2 | 0 | 8/80 | 25/80 | 80/80 | 80/80 | 24,893 (2/2) | 80/80 | 80/80 |
| 40 | 8 | v2 | 2 | 0 | 13/80 | 29/80 | 80/80 | 80/80 | 25,330 (2/2) | 80/80 | 80/80 |
| 80 | 1 | v2 | 2 | 0 | 12/160 | 28/160 | 95/160 | 160/160 | 49,280 (2/2) | 160/160 | 147/160 |
| 80 | 2 | v2 | 1 | 0 | 6/80 | 14/80 | 47/80 | 80/80 | 49,287 (1/1) | 80/80 | 72/80 |
| 80 | 2 | v1 | 1 | 0 | 6/80 | 14/80 | 46/80 | 80/80 | 49,767 (1/1) | — | 76/80 |
| 80 | 4 | v2 | 2 | 0 | 10/160 | 29/160 | 96/160 | 160/160 | 49,274 (2/2) | 160/160 | 158/160 |
| 80 | 8 | v2 | 2 | 0 | 14/160 | 32/160 | 96/160 | 160/160 | 48,525 (2/2) | 160/160 | 160/160 |

Les deux premières vagues v1 ont des lectures initiales successives. La validité simultanée de leurs baux reste indéterminée. Les [baux v2](p3v2/baux.csv) ont été rapprochés pour 30/30 vagues. La marge minimale à la barrière est de 4,541 s. La pause médiane de préparation vaut 2,502 s. La préparation peut modifier le retard en file. La confirmation API et le dernier état du canal sont deux observations distinctes. Une ou deux vagues par cellule ne permettent pas d’isoler un effet causal de la concurrence.

## P5 · Détection, coût et fraîcheur

Les [quatre paires initiales](../runs/hc-20261230/cumul-p5-20261230.csv) et les [six paires HG](../runs/p5-direct/p5.csv) restent séparées. Chaque bras dure 72 secondes. Les GET ci-dessous sont les lectures nominales de la source. Les requêtes à Kubernetes en sont exclues.

| Version | GET/min | Paires | Détections | GET Adaptive | GET PeriodicUniform |
|---|---|---|---|---|---|
| H31 | 120 | 1 | 24/24 | 140 | 144 |
| HC | 120 | 3 | 72/72 | 428 | 432 |
| HG | 120 | 2 | 48/48 | 287 | 288 |
| HG | 180 | 4 | 96/96 | 862 | 863 |

Sur les six bras HG Adaptive, 6/6 présentent au moins un dépassement de τ en [priorité basse](../runs/p5-direct/priorites.csv). Les réglages de fraîcheur diffèrent selon la stratégie. Les détections ne démontrent ni respect systématique de τ, ni absence de famine, ni supériorité à coût égal.

## Portée

Les tirets indiquent une mesure indisponible ou sans objet. Aucune cellule manquante n’est imputée à zéro. Les protocoles ont des objectifs distincts. Aucun taux de réussite commun n’est calculé. Voir les [contrats de lecture](LECTURE.md) et les [conditions propres à P3](p3v2/LECTURE.md).
