# Contrôles de remplacement sur AKS

Le [CSV apparié](p14.csv) reprend huit cas ciblés et une neuvième observation indépendante du plan initial de contrôle. Les neuf cas avaient chacun montré un remplacement en 3.1. Les nouvelles observations sont hors du compteur de 88. Il s’agit du backend B avec journal de décision signé et barrière ReplicaSet, sans filtre eBPF dans ces essais.

| Critère | Huit cas ciblés | B11 grace0 |
|---|---:|---:|
| Remplacement observé en 3.1 | 8/8 | 1/1 |
| Barrière à zéro confirmée en 3.2 | 8/8 | 1/1 |
| Nouveau Pod détecté en 3.2 | 0/8 | 0/1 |
| Nouvelle instance Linux détectée en 3.2 | 0/8 | 0/1 |
| Fin Linux confirmée en 3.2 | 8/8 | 1/1 |
| Suivi strict des cinq flux | 8/8 | 1/1 |

Les 62 entrées de décision ont été vérifiées. Chaque canal est appliqué au dernier relevé. Le contrôleur a attendu la prise en compte de la réduction de réplicas à zéro. Dans les neuf cas, aucun POST d’éviction supplémentaire n’a été nécessaire. Ces essais ne testent donc pas l’ordre temporel d’un POST effectivement émis après cette barrière.

Les six suivis longs bornent leurs confirmations Linux entre 4,245 et 5,005 s depuis la publication de la preuve. B01 default donne 31,796 à 31,810 s, B05 sigterm 2,860 à 2,874 s et B11 grace0 4,970 à 4,984 s, bornes arrondies vers l'extérieur. Les profils et conditions diffèrent. Aucune mesure de service rendu par les processus ne découle de leur présence.

Le résultat est favorable dans ce sous-ensemble sélectionné sur incident. La correction de l’ordre des actions existait déjà dans P14Fix pour cinq de ces cas. Le gain ne peut pas être imputé uniquement au journal signé. Voir les [paramètres et identités](../p14/README.md) et les [contrôles historiques de la même campagne](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/p14fix/resultats.csv).

## Lecture indépendante

Deux lecteurs AKS sur deux nœuds ont refusé le rejeu de l’ancienne décision et une liaison incohérente. L’ancienne autorisation était déjà expirée au moment de ce test. Cette expérience vérifie la lecture du retrait signé après réinstallation du lecteur. Elle ne démontre ni l'absence de fenêtre avant le démarrage du Pod ni la réponse d'un webhook à une requête de création. [Résultat des deux lecteurs](reader.json).
