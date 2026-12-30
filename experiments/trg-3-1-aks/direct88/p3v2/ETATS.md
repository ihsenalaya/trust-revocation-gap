# P3 sur AKS · Absence API et réconciliation

Les [32 vagues](../p3.csv) sont documentées. Dans la strate à renouvellement coordonné, les [30 départs](baux.csv) présentent un bail valide pour chaque cible. Quatre vagues à 80 cibles montrent une divergence entre la confirmation API et le dernier état opérationnel. La strate initiale reste séparée.

| Unité v2 | Appliqué au dernier relevé | Échec avec HTTP 409 | Échec avec HTTP 201 |
|---|---:|---:|---:|
| p3-01-80-4 | 78/80 | 2 | 0 |
| p3-01-80-1 | 75/80 | 2 | 3 |
| p3-02-80-1 | 72/80 | 4 | 4 |
| p3-02-80-2 | 72/80 | 6 | 2 |

Le [rejeu des quatre vagues concernées](canaux.json) rapproche les deux sauvegardes, l’unique POST d’éviction par cible et l’état du dernier relevé. Parmi les 23 canaux concernés, l’opérateur classe 14 réconciliations en conflit et 9 en `rejected` après acceptation de l’éviction. Pour 22/23, la trace s’arrête sans nouvelle prise en charge du même élément après l’indication d’un délai de reprise de 250 ms. Ce délai règle la remise en file. Il ne garantit pas une nouvelle exécution en 250 ms. Une nouvelle prise en charge apparaît pour un conflit dans p3-02-80-2. Sa présence ne garantit pas une mise à jour avant la dernière lecture.

Dans [enforce](../../../trg-3-1-ebpf-enforcement/lecture/controller/trg31_effects.go), la relecture après éviction peut encore trouver une terminaison ou un remplacement. Le code HTTP 201 ne prouve donc pas que le canal sera appliqué immédiatement. La catégorie générique `rejected` ne conserve pas le détail de la cause. Les données ne permettent pas de dater une correction ultérieure ni de conclure à une persistance du processus. Le [contrôle 409 sur une vague distincte](../p3conflict/COMPARAISON.md) ne corrige pas rétrospectivement ces résultats.

Rejeu privé, avec Python et les dépendances du lecteur P3v2, depuis ce répertoire. Pour chaque rang 13, 15, 17, 20, exécuter `python3 -I -B operational.py RANG COPIE1 COPIE2`. Les deux racines contiennent la hiérarchie d88p3v2. Le lecteur exige un seul traitement associé à l’intervalle HTTP de la cible dans le même processus, ainsi que l’empreinte publique de la vague. Les réponses agrégées seules sont publiées.
