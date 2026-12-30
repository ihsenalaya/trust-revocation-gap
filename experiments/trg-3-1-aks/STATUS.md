# TRG 3.1 sur AKS · Priorité aux 420 unités

Le 30 décembre 2026 à 13 h 26 UTC, **8 essais recevables sur 420** (1,90 %). Les quatre paires P5 120-07, 120-23, 120-25 et 120-26 ont été exécutées sur AKS puis vérifiées indépendamment sur les deux copies. Les 96 changements ont été détectés au plus tard à 10 s. Ce critère favorable de détection ne tranche pas l'effet moyen de la stratégie ni l'égalité des coûts. En priorité basse, 11/16 détections à 5 s sous Adaptive, contre 14/16 sous PeriodicUniform.

| Série | Tentés | Recevables | Prévus | Restants |
|---|---:|---:|---:|---:|
| P1 | 0 | 0 | 10 | 10 |
| P2 | 0 | 0 | 40 | 40 |
| P3 | 0 | 0 | 160 | 160 |
| P4 | 0 | 0 | 90 | 90 |
| P5 | 8 | 8 | 120 | 112 |
| Total | 8 | 8 | 420 | 412 |

Aucune censure et aucun bras rejoué dans ces quatre paires. L'arrêt du cluster a été confirmé à 13 h 22 min 43 s UTC. Prochaine acquisition principale au rang 5 après le contrôle distinct du correctif. Le délai entre lectures dépasse τ sur 36/36 intervalles Adaptive Low et 156/156 intervalles Uniform de la première paire. La file ajoutait la durée de traitement à la période. Le contrôle utilise une image différente, hors matrice.

[CSV cumulatif](runs/hc-20261230/cumul-p5-20261230.csv) · [Détail](runs/hc-20261230/RESULTATS_FR.md) · [Rejeu HC](runs/hc-20261230/rejeu.json) · [Rejeu H31](runs/h31-20261230/rejeu.json) · [Arrêt](runs/hc-20261230/puissance.json) · [Contrôle hors matrice](hf/PROTOCOL.md) · [Détail par version](coverage.csv)

## Portée

Les trois essais techniques de révocation signée ont des résultats distincts. [Q1](runs/q1-20261230/Q1_20261230.csv) a satisfait le contrôle prévu. [P2A02](runs/p2a02-20261230/P2_TCP_20261230.csv) et [P2C01](runs/p2c01-20261230/P2_TCP_20261230.csv) présentent un échec de récupération des sessions persistantes. Ils ne mesurent pas les quatre flux HTTP des 40 unités P2. [Analyse des contre-exemples](RESULTATS_AKS_FR.md).

La branche présente uniquement les résultats vérifiés. Les doubles sauvegardes Azure conservent les versions intermédiaires, les incidents et les motifs d'exclusion. Les essais complémentaires, contrôles et exercices de préparation n'entrent jamais dans le total principal. Les mesures de la référence kind restent séparées.
