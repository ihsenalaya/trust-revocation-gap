# Adaptive88 sur AKS, comparaisons hors des 88

## Charge nominale

Un triplet par budget, douze révocations par bras, quatre par priorité. Le [rejeu](REJEU.md) vérifie séparément les deux répliques des archives de chaque triplet. Les 72 changements des six bras ont été observés à 10 s, sans censure. Les intervalles entre lectures ne constituent pas des répétitions indépendantes. Les mesures d'un triplet partagent une trace et un environnement.

| Budget | Bras | GET source en 72 s | High > τ | Medium > τ | Low > τ | Maximum Low |
|---|---|---:|---:|---:|---:|---:|
| [120](n120.csv) | Uniform | 144 | 26/52 | 33/52 | 28/52 | 6,130 s |
| 120 | HG | 144 | 0/68 | 0/52 | 17/36 | 9,143 s |
| 120 | Adaptive88 | 144 | 0/68 | 0/52 | 1/36 | 9,593 s |
| [180](n180.csv) | Uniform | 216 | 40/76 | 40/76 | 44/76 | 4,167 s |
| 180 | HG | 215 | 0/99 | 0/76 | 28/52 | 6,123 s |
| 180 | Adaptive88 | 212 | 0/98 | 0/74 | 2/52 | 6,747 s |

Uniform et Adaptive ont des seuils distincts. À 120, ils valent respectivement 6 et 9 s. À 180, ils valent 4 et 6 s. HG et Adaptive88 partagent les mêmes seuils. Les comparaisons de fréquence n’établissent donc pas la supériorité d’une stratégie à budget et fraîcheur égaux.

**Contre-exemple.** À 120, le nombre de lectures High est le même pour les deux versions Adaptive, 64. La médiane de détection High est pourtant de 3,881–4,177 s pour Adaptive88 contre 2,182–2,471 s pour HG. À 180, la médiane High d’Adaptive88 atteint 2,434–2,725 s contre 1,329–1,619 s pour Uniform. Ces bornes temporelles portent sur quatre événements par classe, sans intervalle statistique. La baisse du nombre de dépassements Low ne démontre ni gain général ni équité. Les maxima Low augmentent aux deux budgets.

### Origine des dépassements

Sur [120](n120-gaps.csv), une réconciliation Low située entre deux lectures n’effectue aucun GET de source. L’échéance suivante est fixée à une seconde. L’intervalle entre fins de lectures atteint 9,592679814 s et traverse le début de la mesure. Sur [180](n180-gaps.csv), une seule des deux violations Low d’Adaptive88 comporte ce passage sans GET. L’autre intervalle atteint 6,045773231 s. La file représente environ 85 ms d’attente et les appels API jusqu’aux en-têtes occupent environ 252 ms entre la prise en charge et le GET de source. Ces éléments localisent le délai sans identifier à eux seuls sa cause côté service.

Les codes 404 de la colonne `kubernetes_error` correspondent aux lectures de contrôle du sélecteur d’injection de panne absent. Le calcul de [tails.py](tails.py) les distingue des autres erreurs et les rapproche des traces de transport. Les totaux API sont inscrits une seule fois par bras, dans la ligne High. Ces requêtes ne sont pas incluses dans le budget de la source.

Pour reproduire les décomptes de dépassements, fournir à `tails.py` les deux copies privées dans le même format qu’à `review.py`, puis acheminer sa sortie vers `python3 -I -B projection.py n120.csv` ou l’équivalent pour 180. Les résumés publics ne contiennent ni accès au stockage ni identifiant de Pod.

## Surcharge de la source

Le délai injecté d’une seconde par GET ne modifie ni les POST ni les seuils. Il est actif pendant la fenêtre de 72 s. Les six bras ont détecté leurs douze changements. La colonne à 10 s donne les détections certaines, puis les cas indécidables à cet horizon.

| Budget | Bras | GET source | Détectés à 10 s | Indécidables à 10 s | High > τ | Medium > τ | Low > τ |
|---|---|---:|---:|---:|---:|---:|---:|
| [120](s120.csv) | Uniform | 64 | 8/12 | 0 | 24/27 | 24/24 | 22/24 |
| 120 | HG | 66 | 10/12 | 0 | 22/30 | 23/26 | 20/21 |
| 120 | Adaptive88 | 66 | 11/12 | 1 | 20/28 | 24/25 | 22/24 |
| [180](s180.csv) | Uniform | 67 | 6/12 | 2 | 27/27 | 24/27 | 24/24 |
| 180 | HG | 67 | 9/12 | 0 | 24/26 | 25/28 | 23/24 |
| 180 | Adaptive88 | 67 | 6/12 | 1 | 24/24 | 24/28 | 24/26 |

À 180, Adaptive88 ne détecte qu’un événement High sur quatre à 10 s, contre quatre sur quatre pour HG. Les trois autres sont tardifs. Cette observation défavorable contredit une amélioration systématique de High. Le maximum Low baisse cependant à 12,898 s contre 15,749 s pour HG.

Le traitement séquentiel exige au moins 12 s pour servir douze GET soumis à une latence minimale de 1 s. Il est impossible de tenir durablement les douze échéances de 6 ou 9 s ainsi. Aucune augmentation du budget nominal ne permet à elle seule de dépasser ce plafond de service. Les [retards à 120](s120-gaps.csv) et [à 180](s180-gaps.csv) d’Adaptive88 ne contiennent aucun passage intermédiaire sans GET. La correction spécifique au cache ne peut donc pas expliquer cette surcharge. Aucune garantie d’absence de famine n’est établie sur ces courtes fenêtres. La surcharge simulée est une perturbation contrôlée de la source réelle du laboratoire AKS et ne représente pas une distribution de latences de production.
