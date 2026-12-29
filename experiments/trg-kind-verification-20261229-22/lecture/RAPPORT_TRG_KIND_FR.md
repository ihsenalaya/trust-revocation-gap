# TRG sur kind · Rapport de vérification du 29 décembre 2026

**La correction rétablit 30 verdicts défavorables historiques. La synthèse P1/P4 passe de 36 à 66 sur 100 essais principaux.** Les registres les comptaient déjà. La couverture globale reste de 380/420. Le test réseau P2 demeure indéterminé. Les autres séries restent closes.

[Tableau avant et après](STATUS.md) · [Matrice principale](export/coverage.csv) · [Tentatives](export/attempts.csv) · [39 contrôles](export/supplementary.csv) · [Validation](VALIDATION.md)

## Correction des verdicts P1/P4

La synthèse d’origine écrivait « retained » dans le champ du verdict historique. Le comptage de « failed » rendait donc zéro, y compris pour les essais défavorables. Le [calcul corrigé](analyse/p14/synthese.py) garde l’indicateur d’inclusion dans « included ». Il exige pour chacune des 50 tentatives historiques retenues une jointure unique avec la couverture puis le registre des tentatives. Une référence absente ou contradictoire arrête le calcul. Le statut technique de la première tentative de B03 sigterm et la reprise scientifique demeurent distincts.

| Profil | Historique, failed/n | Reprise, failed/n | Cumul |
|---|---:|---:|---:|
| P4 default | 11/15 | 15/15 | 26/30 |
| P4 grace0 | 6/15 | 5/15 | 11/30 |
| P4 sigterm | 11/15 | 13/15 | 24/30 |
| **P4 ensemble** | 28/45 | 33/45 | 61/90 |
| **P1 longs** | 2/5 | 3/5 | 5/10 |

Les lignes de profil détaillent le total P4. Elles ne s’y ajoutent pas. Les 391 tentatives principales comprennent 314 résultats ok, 66 résultats failed et 11 invalides. Ces dernières ont un motif technique, et leur reprise reste liée. Les résultats scientifiques défavorables restent dans les 380 résultats.

Le [comparatif automatique](checks/correction-p14.json) retrouve 50 libellés historiques corrigés et 12 compteurs affectés, y compris les sous-groupes ciblés. Il confirme l’identité des autres cellules comparables des deux tableaux et des sept autres fichiers de synthèse, dont les chronologies, durées, intervalles, signes et effectifs. Les [bornes de mesure](synthese/p14/signes.csv) décrivent l’incertitude temporelle. Les IC à 95 % proviennent des blocs, vagues ou paires entières.

## RQ1 · Sensibilité des sources historiques

Les [dates sources](reference/history/timestamps.csv) et les [appariements](historique/rq1-pairs.csv) donnent une médiane de 18 s sur 944 observations Rekor (IC 16 à 20,5) et de 1 056,1965 s sur 274 écarts NVD moins OSV (IC 0,457 à 1 977,94). GHSA moins OSV passe de 86 422 s sur 253 paires à 11 304,562 s sur 155 paires après exclusion de mai 2022. La sensibilité au filtre est importante. Il manque 25 réponses OSV, 23 GHSA et une NVD, avec une erreur NVD. Les 56 observations Rekor sans début de validité restent exclues. [Résultats et IC](historique/historical.json). Ces délais ne s’ajoutent pas à la chronologie TRG.

## RQ2 · Décision, état et éviction

Pour les 45 essais courts de reprise, les médianes de t₀ à la confirmation API valent 37,406 à 37,420 s pour default, 4,717 à 4,732 s pour grace0 et 4,974 à 4,986 s pour sigterm. Le délai de grâce et la réaction de PID 1 changent ensemble. TRG demande zéro réplique avant l’éviction. La transition interne est datée en début de réconciliation. Elle ne mesure pas l’écriture du statut. Sur 81 observations de reprise hors pilotes, 11 PUT permettent de resserrer l’intervalle d’état. Les 70 autres cas conservent les bornes GET. [Décomposition et chronologies](synthese/p14/RQ23.md) · [Attribution et conflits](synthese/p14-put/RQ23-put.md).

## RQ3 · Observations API, CRI, Linux et réseau

**Durée de suivi.** P1 atteint les 60 s sur 4/5 longs historiques et 5/5 nouveaux, soit 9/10. Le suivi indépendant de 04 est couvert. Il ne prolonge pas l’historique de 59,923182 à 59,976021 s. Les remplacements observés dans les longs 04 et 05 sont conservés.

**Fin Linux.** P4 confirme 35/45 fins globales historiques et 43/45 de reprise, soit 78/90. Les 20/45 stabilités simultanées strictes historiques mesurent autre chose. La présence Linux après confirmation est certaine dans 53/90 cas après API et 23/90 après CRI, ces derniers concernant des remplaçants. B20 et B22 sigterm restent censurés. Les dix triplets ciblés prolongés ont 30 fins globales confirmées, sans modifier les dix censures historiques dont B12. Voir les [séquences](synthese/p14/sequences.csv).

**Comparaison.** Depuis la publication sur 30 triplets, grace0 − sigterm vaut −0,271 à −0,240 s en médiane pour l’API confirmée (IC −0,494 à −0,231), et +2,193 à +2,315 s pour le CRI confirmé (IC +1,964 à +4,309). Les six ordres apparaissent cinq fois. Le classement s’inverse. Pour l’API depuis l’état borné les signes sont moins nets, avec 11 indécidables sur 30 et p ajusté de Holm de 0,401. La sensibilité aux PUT directement reliés donne 0,1975.

![Contrastes P4](figures/p4.svg)

### P2 · Deux arrêts distincts

Le [pilote inter-nœuds 01](synthese/p2/attempts.csv) est invalide avant révocation. Les trois GET portent la même preuve v1 TRUSTED, signée et vérifiée sur l’archive privée. Il comporte 16 succès de santé de la cible et 14 du témoin. Aucun GET du client n’est enregistré. L’amplitude UTC moins temps monotone atteint 49,619590 ms sur les sondes et l’origine. Aucun t₀ ni verdict attribuable. La restauration n’a pas été testée. Le [rejeu public](analyse/p2/REJEU.md) reproduit l’invalidité à partir des observations. Les flux Cilium positifs et négatifs ont seulement été testés sur des cas synthétiques lors de cette révision.

**Comparaison historique.** Sur les trois [enregistrements antérieurs](checks/horloges-relatives.csv), 0 des 1163 fenêtres glissantes de 481 lectures à 250 ms satisfont le seuil. La plus faible amplitude vaut 6,640464 ms. Ces fenêtres se chevauchent.

**Préqualification de la reprise.** Le lanceur officiel a été appelé une fois. Le 2026-12-29, entre 08:26:49 et 08:28:49 UTC, les 481 relevés espacés de 250 ms donnent 105,736007 ms pour une limite de 5 ms. Le code 75 vient de cette sonde avant le collecteur. Le registre ne contient donc aucune nouvelle tentative. La durée monotone mesurée entre les milieux des lectures vaut 120,000075 s. Les intervalles élémentaires vont de 249,283 à 250,729 ms. Aucune lecture n’a été retirée.

| Index depuis zéro | Fenêtre UTC de la discontinuité | Variation en ms |
|---:|---|---:|
| 99 | 08:27:13.869–08:27:14.142 | 22,231 à 22,245 |
| 219 | 08:27:43.892–08:27:44.185 | 43,437 à 43,449 |
| 339 | 08:28:13.935–08:28:14.203 | 17,404 à 17,419 |
| 459 | 08:28:43.953–08:28:44.225 | 22,594 à 22,609 |

![Variation de l’écart d’horloge](synthese/prequalification/horloge.svg)

**Diagnostic.** Les travaux de hachage et de rejeu ont été décalés hors de la sonde. La charge moyenne Linux à une minute est passée de 5,00 pendant l’inventaire à 2,96 juste avant, puis à 0,54. L’utilisation CPU moyenne de l’invité sur les relevés encadrants vaut 4,25 % hors attente d’E/S. La plus grande largeur d’appel vaut 0,707 ms. Ces données ne suffisent pas à imputer les sauts à la charge.

Le système hôte a signalé une sortie de veille moderne à 08:13:34 UTC. Le journal de l’invité mentionne un recul d’horloge vers 02:30 UTC. Aucun de ces événements ne coïncide avec la fenêtre. Aucune reprise globale WSL n’a été exécutée. Le compteur de paquets NTP passe de 5 103 à 5 107. La synchronisation est signalée active et l’intervalle NTP annoncé vaut 32 s. L’horloge Linux est TSC, la synchronisation implicite Hyper-V est activée. Les quatre sauts espacés de 30 s suggèrent un ajustement périodique, sans établir son origine. Les compteurs et journaux accessibles ne datent pas chaque correction. [Relevés complets](export/prequalification/releves.csv) · [Recalcul](synthese/prequalification/controle.json) · [Reçu du lanceur](export/prequalification/recu.json).

**Ordre de reprise.** Le [lanceur](v2.2/trg-kind-20261228t1329z-3b4e2d1/continuation/src/runner.py) sélectionne les pilotes puis le plan principal. Le [gestionnaire des tentatives](v2.2/trg-kind-20261228t1329z-3b4e2d1/continuation/src/lab.py) cherche la tentative précédente dans la même phase. Le premier pilote devra reprendre avec un lien `retry_of` vers `pilot-p2-plan-01-02492755512a`. La préqualification a empêché cette écriture. Le pilote 04 sans révocation suit le pilote 01. Les deux doivent être qualifiés avant de mesurer les 30 quarantaines et 10 témoins du plan principal. [Correspondance des tentatives](synthese/concordance/p2-liaisons.csv).

**Décision.** Aucun blocage réseau ni défaut de politique ne peut être conclu. La cible reste dédiée et active. Une intervention distincte sur la synchronisation de la plateforme devrait rendre l’écart stable à 5 ms ou moins pendant 120 s et pendant chaque essai. La modification minimale à étudier avec l’administrateur est une correction des ajustements discontinus de l’horloge invitée tout en gardant la synchronisation active. Il faut d’abord identifier l’émetteur des sauts par une trace horodatée des corrections hôte et invité. Aucun réglage partagé n’a été modifié. Ne pas rejouer en boucle.

## RQ4 · Coût et délai des consultations

| Budget nominal | GET Uniform / Adaptive | Écart agrégé | Compteurs rapprochés | Coût comparable |
|---:|---:|---:|---:|---|
| 120 | 4318 / 4320 | 0,0463 % | 59/60 | non |
| 180 | 6470 / 6458 | 0,1856 % | 60/60 | oui |

Les 60 paires sont complètes. Le GET tardif historique 120-24 commence à +72,001855524 s après le début du relevé utile et précède le relevé final. Il explique 142 GET nominaux pour 143 incréments. L’accord entre relevés ne modifie pas le critère initial. L’écart individuel de 2,421 % à 180-20 reste diagnostique. Le seuil de 2 % porte sur le budget agrégé. Les sept intervalles PUT UTC et API monotones historiques disjoints restent isolés.

Les 1 440 événements sont détectés à 10 s. À 180 uniquement, le critère de coût est rempli. La différence appariée de délai Adaptive − Uniform en High est bornée entre −0,936 et −0,405 s (IC descriptif −1,133 à −0,206), en Low entre +0,505 et +1,035 s (IC +0,168 à +1,363). En Medium l’IC inclut zéro, sans démonstration d’équivalence. Les réglages de fraîcheur sont 6/9 s à 120 et 4/6 s à 180. La comparaison porte sur ces configurations natives, sans limiteur global. Les fenêtres brèves ne garantissent pas l’absence de famine. [Analyse par classe](synthese/p5/RQ4.md) · [Sensibilité PUT](synthese/p5-put/RQ4-put.md)

![Mesures P5](figures/p5.svg)

## RQ5 · Vagues et concurrence

Les 156 premières vagues exploitables sur 160 donnent 2 935 confirmations finales à 10 s sur 5 680 observations. Quatre premières tentatives invalides à 80 laissent 320 occurrences inconnues. Le cinquième incident concerne une reprise de la vague p3-04-80-4. Les bornes sont 48,9 à 54,2 % sur les 6 000 occurrences de 80 manifestes à couche commune. Sur les vagues de 80, 2 167 premières séquences donnent 792 confirmations finales à 10 s sur 2 880 mesurables. Les quatre compléments passent les contrôles stricts. La convergence à 60 s ne démontre pas une stabilité continue de 60 s.

À 80, la comparaison de 1 à 8 réconciliations donne −5,87 s en médiane sur 9 paires comparables (IC −7,47 à −4,41). Sur la reprise seule, l’attente moyenne en file passe en médiane de 5,31 à 2,01 s et le CPU de 3,46 à 4,44 s par vague. Parmi les comparaisons adjacentes, seul le passage de 2 à 4 à 40 artefacts franchit le seuil après correction sur 15 tests par taille (−1,09 s, 10 paires, p ajusté 0,02930). La famille de tests est un choix analytique. Les deux nœuds partagent un hôte. Ces mesures ne suffisent pas à établir un goulot causal. [Vagues et coûts](synthese/p3/RQ5.md) · [Contrastes adjacents](synthese/p3-adjacent/RQ5-adjacent.md) · [Première et dernière confirmations](synthese/p3-temps/horizons.csv)

![Convergence P3](figures/p3.svg)

Référence de comparaison `34f4612514f94c719c802485ce6d4d641a3187fc`. La [procédure de reprise](REJEU.md) exige la cible privée existante et le même protocole gelé.
