# TRG 3.1 sur AKS · historique_31

**20/420 essais vérifiés (4.76 %).** Il reste 400 essais. Chaque paire P5 comprend deux bras, avec le même train de retraits signés. Les quatre premières paires conservent leurs binaires et leurs résultats. Les mesures suivantes utilisent la file corrigée, avec l’échéance calculée depuis le début du contrôle. La comparaison entre versions reste descriptive.

| Série | Recevables | Prévus | Restants |
|---|---:|---:|---:|
| P1 | 0 | 10 | 10 |
| P2 | 0 | 40 | 40 |
| P3 | 0 | 160 | 160 |
| P4 | 0 | 90 | 90 |
| P5 | 20 | 120 | 100 |

[Huit bras initiaux](runs/hc-20261230/cumul-p5-20261230.csv) · [Détail par version](coverage.csv) · [Nouveaux bras P5](runs/p5-direct/p5.csv) · [Mesures par priorité](runs/p5-direct/priorites.csv)

| Lot AKS | Bras | Détections | Certaines à 10 s | Intervalles au-delà de τ | Vérification |
|---|---:|---:|---:|---:|---|
| [r05-r07](runs/p5-direct/r05-r07/p5.csv) | 6 | 72/72 | 72/72 | 425/1221 | [Rejeu](runs/p5-direct/r05-r07/rejeu.json) |
| [r08-r10](runs/p5-direct/r08-r10/p5.csv) | 6 | 72/72 | 72/72 | 408/1223 | [Rejeu](runs/p5-direct/r08-r10/rejeu.json) |

Les deux archives privées sont relues à l’octet près, les signatures et la liaison au rang précédent sont contrôlées. Les mesures publiques distinguent les GET vers la source sur 72 s, les incréments du compteur et les appels à l’API Kubernetes. Le critère favorable de couverture P5 porte sur les détections. Un dépassement de τ reste visible même quand toutes les révocations sont détectées. Les délais encadrent la lecture du statut depuis la publication. La mesure en mode audit ne prouve aucune coupure de trafic. Une supériorité à coût égal ne peut pas être déduite des seules paires présentées.

Les lots directs utilisent kubectl sur le cluster de test avec le même collecteur et les mêmes stimuli. Le reçu de lancement est lié au lot par son empreinte. Le contrôle distinct HF n’a pas conditionné le démarrage de cette série directe et ne figure pas dans le dénominateur. Les pilotes TCP sont également exclus.

## Portée

Les trois essais techniques de révocation signée ont des résultats distincts. [Q1](runs/q1-20261230/Q1_20261230.csv) a satisfait le contrôle prévu. [P2A02](runs/p2a02-20261230/P2_TCP_20261230.csv) et [P2C01](runs/p2c01-20261230/P2_TCP_20261230.csv) présentent un échec de récupération des sessions persistantes. Ils ne mesurent pas les quatre flux HTTP des 40 unités P2. [Analyse des contre-exemples](RESULTATS_AKS_FR.md).

La branche présente uniquement les résultats vérifiés. Les doubles sauvegardes Azure conservent les versions intermédiaires, les incidents et les motifs d'exclusion. Les essais complémentaires, contrôles et exercices de préparation n'entrent jamais dans le total principal. Les mesures de la référence kind restent séparées.
