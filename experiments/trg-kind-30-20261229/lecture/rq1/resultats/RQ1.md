# RQ1 · Que mesurent les dates de publication ?

**Les écarts varient fortement selon les avis retenus.** Dans l’historique, la médiane NVD moins OSV passe de 1 056,1965 s à 251,3325 s lorsque la présence d’une date GHSA devient obligatoire. La médiane GHSA moins OSV passe de 24,0061 h à 3,1402 h en retirant les avis GHSA datés de mai 2022.

Les dates déclarées ne permettent pas de mesurer la première disponibilité auprès d’un client. Elles ne s’ajoutent à aucun des délais expérimentaux TRG.

## Recalcul historique

| Écart signé | n | Négatifs | Zéros | Positifs | Médiane (s) | Médiane (h) | IC à 95 % (s) |
|:--|--:|--:|--:|--:|--:|--:|:--|
| Intégration Rekor − début de validité | 944 | 0 | 82 | 862 | 18 | 0,005 | 16 à 20,5 |
| NVD − OSV | 274 | 0 | 118 | 156 | 1 056,1965 | 0,2934 | 0,457 à 1 977,94 |
| NVD − OSV, trois sources | 252 | 0 | 117 | 135 | 251,3325 | 0,0698 | — |
| GHSA − OSV | 253 | 2 | 0 | 251 | 86 422 | 24,0061 | 66 673 à 88 228 |
| GHSA − OSV, trois sources | 252 | 2 | 0 | 250 | 86 421 | 24,0058 | — |
| GHSA − OSV, hors mai 2022 | 155 | 2 | 0 | 153 | 11 304,562 | 3,1402 | 9 344,613 à 24 924,618 |
| GHSA − OSV, mai 2022 | 98 | 0 | 0 | 98 | 97 937 596,942 | 27 204,888 | 81 980 025,47 à 103 445 614,193 |
| GHSA − NVD¹ | 276 | 3 | 0 | 273 | 15 383,045 | 4,2731 | — |
| GHSA − NVD¹, trois sources | 252 | 3 | 0 | 249 | 24 341,8715 | 6,7616 | — |

¹ La différence GHSA moins NVD est une comparaison exploratoire ajoutée dans l’[avenant](../AVENANT.md). Les lignes de population se recouvrent. Les zéros et les écarts négatifs sont conservés. Le tiret signale une statistique non calculée.

**Rekor.** Sur 1 000 indices distincts, 56 n’ont pas de début de validité extrait. Les couples disponibles sont 0/2 en 2022, 15/23 en 2023, 37/51 en 2024, 259/273 en 2025 et 633/651 en 2026, selon l’année d’intégration. Les médianes correspondantes, lorsqu’elles existent, sont 1, 21, 18 et 18 s. L’heure de début de validité X.509 peut différer de l’émission effective et de la signature. L’intégration est horodatée par Rekor. La plus grande différence atteint 68 575 s. Cette table seule ne certifie ni l’autorité émettrice de chaque certificat ni le temps de propagation d’une révocation.

**Couverture des CVE.** Les 300 identifiants sont distincts. OSV fournit 275 dates, NVD 298 et GHSA 277. Il manque 25 réponses OSV, 23 GHSA et une NVD, avec une erreur NVD supplémentaire. Les absences se recouvrent. Une CVE n’a aucune date. À elle seule, l’année d’identifiant 2026 rassemble 22 des 25 absences OSV pour 77 des 300 identifiants. Le filtre des trois sources conserve 252 CVE. Hors mai 2022 il en conserve 154, avec des médianes de 2 936,932 s pour NVD moins OSV et 11 075,545 s pour GHSA moins OSV.

**Origine et précision.** La [documentation des champs](../SOURCES.md) distingue la date de publication déclarée, la modification et l’observation par requête. L’extraction historique prenait la première entrée NVD et le premier avis GHSA renvoyés. La NVD encode ici 298 dates à la milliseconde sans suffixe, interprétées en UTC selon sa documentation. Les 277 dates GHSA sont à la seconde UTC. OSV fournit 213 dates à la milliseconde et 62 à la seconde, en UTC. Avec une marge d’une unité affichée sur chaque borne, l’ordre reste sensible pour 160/944 couples Rekor et 126/274 couples NVD–OSV, zéros inclus. Les deux écarts négatifs GHSA moins OSV, −7 225,869 et −598 281,888 s, dépassent largement cette marge.

**Concentration.** Sur 277 avis GHSA, 99 sont datés de mai 2022, dont 98 appariés avec OSV. Les 13 et 24 mai en regroupent 28 et 46. Au total, 49 lignes GHSA partagent leur horodatage exact avec une autre. Le [rattrapage d’avis historiques NVD annoncé par GitHub](https://github.blog/changelog/2022-06-08-all-historical-nvd-advisories-are-now-listed-on-github/) rend plausible un effet d’importation. La cause de chaque regroupement reste inconnue. Les deux sources peuvent aussi partager un amont, comme le montre la [documentation des sources OSV](https://google.github.io/osv.dev/data/). Les égalités n’établissent pas une diffusion instantanée.

### Sensibilité à l’année de publication OSV

| Année de publication OSV | NVD − OSV, n | Médiane (h) | GHSA − OSV, n | Médiane (h) |
|:--|--:|--:|--:|--:|
| 2007 | 1 | 0 | 1 | 131 641,71056 |
| 2013 | 2 | 0,00018 | 2 | 74 830,87 |
| 2015 | 1 | 0,00001 | 1 | 56 454,81472 |
| 2016 | 2 | 0 | 2 | 48 131,35318 |
| 2017 | 18 | 0 | 18 | 41 033,617 |
| 2018 | 12 | 0 | 12 | 36 551,02785 |
| 2019 | 31 | 0 | 31 | 26 349,28631 |
| 2020 | 17 | 0 | 16 | 16 823,60075 |
| 2021 | 21 | 0 | 21 | 5 402,03369 |
| 2022 | 34 | 14,75852 | 35 | 24,00639 |
| 2023 | 25 | 1,04631 | 22 | 21,50556 |
| 2024 | 14 | 0,73372 | 13 | 1,95911 |
| 2025 | 30 | 0,60959 | 25 | 2,04119 |
| 2026 | 66 | 0,76918 | 54 | 2,52936 |

En datant les périodes par OSV, la médiane GHSA moins OSV est de 22 886,73 h avant mai 2022 (119 paires), 24,01 h pendant le mois (4) et 2,58 h après (130). Dater le filtre par GHSA donne une population différente, exposée dans le premier tableau. Les petites strates restent descriptives. Les [sensibilités](sensibilites.csv) détaillent années CVE, années par source, périodes et heures UTC. Les [regroupements](regroupements.csv) isolent jours et instants communs.

## Cohorte indépendante par identifiants

Les 24 premières pages mensuelles de la [GitHub Advisory Database](https://github.com/advisories) ont fourni 2 400 avis publiés de janvier 2024 à décembre 2025 et classés reviewed lors du relevé. Les exclusions portent sur 329 avis sans clé unique, 19 avis retirés et 2 CVE historiques. Sur 2 050 avis admissibles, le rang déterministe a fixé 20 CVE par mois, soit 480 CVE disjointes des 300 historiques. La première page mensuelle surreprésente les débuts de mois. Les sept premiers jours regroupent 299/480 observations. Cette sélection restreint toute généralisation.

L’interruption de capacité a suivi les 24 pages GHSA et les 15 premiers lots NVD. Le journal reste partiel. Les mois et sources non consultés sont identifiés séparément. Le journal comporte 24 appels GHSA, 15 lots NVD et 0 appels OSV. Sur les 480 CVE fixées, les états sont les suivants.

- GHSA — 480 exploitables.
- NVD — 180 non demandées, 298 exploitables, 2 retirées ou rejetées.
- OSV — 480 non demandées.

| Écart signé | n | Négatifs | Zéros | Positifs | Médiane (s) | Médiane (h) | IC à 95 % (s) |
|:--|--:|--:|--:|--:|--:|--:|:--|
| NVD − OSV | 0 | 0 | 0 | 0 | — | — | — |
| NVD − OSV, trois sources | 0 | 0 | 0 | 0 | — | — | — |
| GHSA − OSV | 0 | 0 | 0 | 0 | — | — | — |
| GHSA − OSV, trois sources | 0 | 0 | 0 | 0 | — | — | — |
| GHSA − NVD¹ | 298 | 72 | 0 | 226 | 4 527,9365 | 1,2578 | 1 342,6435 à 4 584,733 |
| GHSA − NVD¹, trois sources | 0 | 0 | 0 | 0 | — | — | — |

Sur les 298 paires GHSA–NVD disponibles, GHSA porte une date antérieure dans 72 cas et une date postérieure dans 226 cas. La médiane signée est de 1,2578 h. L’ordre des appels suit le calendrier des avis. Les mois observés en premier ne représentent pas les mois manquants.

La médiane de modification moins publication vaut 174,5261 h pour GHSA (n = 480), 16 431,9902 h pour NVD (n = 298). Ces mises à jour peuvent inclure des révisions de fond ou de métadonnées. Le motif ne figure pas dans les données conservées.

La cible indicative de 385 paires n’est pas atteinte pour tous les appariements avec OSV. Aucune consultation OSV n’a eu lieu dans cette nouvelle série. L’absence de mesures ne décrit pas la disponibilité du service. Le calcul de précision vise une proportion sous indépendance théorique. Il ne garantit pas la précision des médianes. Les IC historiques reproduisent 5 000 tirages de lignes, sans modéliser les importations communes. Les IC de la nouvelle série rééchantillonnent les mois GHSA entiers, à partir de huit mois observés, avec 5 000 tirages. Ils ne corrigent pas les biais de sélection ou les données manquantes. Les [bornes de sensibilité](bornes_positifs.csv) portent sur la fraction strictement positive et non sur la médiane.

**This product uses the NVD API but is not endorsed or certified by the NVD.** Les dates sont projetées à partir de [GitHub Advisory Database](https://github.com/advisories), [NVD](https://nvd.nist.gov/) et, selon couverture, [OSV](https://osv.dev/). [Sources et attributions](../SOURCES.md) · [Plan initial](../PROTOCOLE.md) · [Table de synthèse](resume.csv) · [Couverture et états](etats.csv)
