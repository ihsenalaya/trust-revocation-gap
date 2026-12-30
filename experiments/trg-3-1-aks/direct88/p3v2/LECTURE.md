# Lire les résultats P3 sur AKS

La [couverture du plan](../couverture.csv) compte des **vagues**. Chaque ligne de [p3.csv](../p3.csv) correspond à une tentative recevable d’une position. Les horizons comptent des **cibles** dans cette vague. Les cibles partagent l’opérateur, la file, les nœuds et le débit de l’API. Pour une comparaison entre concurrences, conserver la taille de vague, le bloc et la version de mesure. Un total de cibles sur plusieurs tailles accorde davantage de poids aux grandes vagues.

## Versions et filiation

| Rangs du plan | Strate | Mesure initiale et lecteur |
|---|---|---|
| 01 et 02 | `P3-wave-v1` | Lectures successives des canaux avant la barrière. [Rejeu d’origine](../p3/audit.py). Le rang 02 provient de la tentative 2 après un [incident de capacité avant mesure](../p3/REPRISE.md). |
| À partir de 03 | `P3-renew-v2` | Renouvellement coordonné pendant une pause de la file. [Image du collecteur](image.json), [rejeu v2](audit.py) et [filiation](README.md). |

Rapprocher `unit` de `id_source` dans la couverture et `result_sha256` de `sha256_resultat`. Pour v2, joindre [baux.csv](baux.csv) sur `unit`, `raw_sha256` et `result_sha256` en vérifiant aussi la taille et la concurrence. Une ligne v2 manquante dans ce tableau laisse la preuve de bail à vérifier. Les contrôles complémentaires [P3Fix](../p3fix/ETATS.md) et [P3Conflict](../p3conflict/README.md) réutilisent des identifiants de stimulus hors matrice. Ils ne remplacent aucune vague. Leurs réponses HTTP ne peuvent pas être attribuées à une vague principale par simple égalité de `unit`.

## Ce que valide le statut

Une confirmation par cible retient le plus tardif des trois constats suivants, dans la dernière séquence satisfaisant les critères jusqu’à la fin du suivi.

- L’ArtifactTrustAssessment et sa source indiquent la révocation avec l’action `evict`.
- Le Deployment porte le marqueur de réduction à zéro et demande zéro réplica.
- Les listes de Pods confirment l’absence pendant au moins une seconde. Une réapparition ou un intervalle de plus de 750 ms entre deux fins de lecture réinitialise cette confirmation.

Le statut `ok` exige toutes les confirmations à 60 s au plus par cible et au moins 3 s de stabilité de la vague après convergence. Le rejeu classe `censored` une mesure recevable qui n’atteint pas ce critère. Une interruption technique invalide ne couvre pas de position. Une cellule vide indique une valeur indisponible.

**Le canal de décision a son propre indicateur.** `final_channel_applied` compte les canaux `REVOKED` et `applied` au dernier relevé. Ce nombre peut être inférieur à `size` malgré un statut `ok`. Le complément ne permet pas de déduire le motif, le nombre de conflits HTTP 409 ou leur durée. Il faut rapprocher les réponses d’éviction et les canaux de la même archive. Aucune de ces observations API ne démontre à elle seule l’arrêt d’un processus Linux ou une perte de connectivité.

## Délais et couverture de l’observation

| Colonne | Origine et unité |
|---|---|
| `size`, `workers` | Nombre de cibles et plafond de réconciliations concurrentes. |
| `by_horizon` | Nombres cumulés confirmés à 5, 10, 30 et 60 s depuis le champ signé `issued_at` propre à chaque cible. Dénominateur de chaque horizon égal à `size`. |
| `trigger_spread_ns` | Écart entre dernière et première signatures de révocation. |
| `first_ns`, `convergence_ns` | Temps entre la **première signature de la vague** et respectivement la première et la dernière confirmation. La convergence nécessite toutes les confirmations. |
| `stable`, `api_gaps_per_wave` | Stabilité finale et nombre d’intervalles supérieurs à 750 ms entre fins de listes de Pods après barrière. Zéro ne garantit pas la cadence des lectures de statuts et de Deployments. |

Le suivi des trois flux couvre au moins 60 s après la dernière signature. Les délais mesurent les constats aux instants de lecture et incluent la cadence de sondage. Les colonnes en `_ns` s’expriment en nanosecondes. Le calcul historique des horizons lit les dates de signature à la microseconde. Le contrôle v2 des baux conserve les fractions jusqu’à la nanoseconde.

## Baux et coût du renouvellement

`pre_snapshot_applied_unexpired_at_barrier` compte les canaux lus avant le départ en état `TRUSTED` et `applied` dont l’expiration lue dépasse la barrière. En v1, ces lectures ne sont pas simultanées. La validité commune à la barrière reste indéterminée. L’absence d’une ligne de bail v1 ne vaut pas zéro.

En v2, le [rejeu des baux](../p3fix/audit.py) contrôle la génération, les identités, les signatures, l’état appliqué et les expirations au départ. `valid_at_barrier` doit égaler `size`. Le bail de 12 s part de la signature de confiance renouvelée. La plus proche expiration doit dépasser la barrière de plus de 505 ms (`min_margin_ns`) et la dernière validation de révocation à la source, `server_committed_at`, de plus de 5 ms (`min_commit_margin_ns`). Ces bornes ne garantissent pas la continuité des autorisations avant le renouvellement ou pendant toute la vague.

- `refresh_ns` couvre la demande de renouvellement jusqu’au signal prêt. `pause_ns` va de la fin des réconciliations en cours à la libération de la file. Les deux intervalles se recouvrent.
- `preparation_api_calls` et `preparation_cpu_seconds` mesurent les différences entre deux relevés de l’opérateur entourant la préparation. Ils peuvent inclure la fin des tâches déjà lancées. Les requêtes propres au collecteur restent hors de ce compteur. `preparation_io_limit` borne les entrées et sorties de préparation séparément de `workers`.
- `cpu_seconds` mesure la consommation CPU de l’opérateur entre relevés de mesure, hors préparation v2. `peak_rss` est le maximum **échantillonné** de sa mémoire résidente en octets. Ces valeurs ne couvrent ni les nœuds entiers ni les autres processus.
- `queue_median_ns` et `queue_max_ns` décrivent le retard à l’échéance des réconciliations lancées entre la barrière et le dernier relevé de Pods. Une échéance peut précéder la barrière et inclure la pause. Ce retard ne mesure pas une durée de service. Il ne s’ajoute pas au délai de convergence.

Pour le rapport, conserver par vague le rang, la tentative, la strate, les deux empreintes et ces indicateurs avec leurs dénominateurs. Présenter séparément les coûts de préparation et de mesure. Les écarts de charge de fond, de version et d’âge de la file limitent les comparaisons causales entre vagues.
