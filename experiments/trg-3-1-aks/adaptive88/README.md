# Adaptive88 · variante logicielle de P5

**Statut.** Binaire compilé, essais logiciels réussis, aucune mesure de cette variante sur AKS. Le dossier ne remplace ni les rapports originaux ni les opérateurs des essais précédents. Les essais ci-dessous ne font avancer aucun compteur d’acquisition.

## Diagnostic sur les lots déjà publiés

Les six paires HG des rangs 05 à 10 proviennent des deux rejeux publics à la révision `af5e0459ceb0cb0c6df172b2832bd8f9c360ff99`. [audit.py](audit.py) contrôle leurs empreintes, la chaîne des résultats depuis HC rang 4, les deux stratégies, le statut de chaque bras et la concordance des dénominateurs. Il utilise les agrégats de rejeu publics. Ce calcul ne relit pas les signatures originales.

| Budget GET/min | Paires | Low au-delà de τ | High au-delà de τ | Medium au-delà de τ | Plus grand intervalle Low |
|---|---:|---:|---:|---:|---:|
| 120 | 2 | 34/72 | 0/135 | 0/104 | 9,156332204 s |
| 180 | 4 | 101/208 | 0/398 | 0/304 | 6,858777961 s |

Pour Adaptive, 135/280 intervalles Low dépassent le seuil entre fins de lectures corroborées. L’un de ces dépassements ne se prête pas à la décomposition. Les 134 autres totalisent 8,626 s d’excès, dont 1,745 s d’attente après échéance et environ 6,889 s de variation entre départ et début de GET. La variation de durée du GET est de −0,008 s et il reste un résidu d’horloge. Ces valeurs sont des sommes conditionnées par le dépassement. Les écarts ne démontrent pas un goulot causal de l’API. La période est déjà ancrée au départ dans HG. Aucun des 134 intervalles reliés n’ajoute systématiquement la durée de la réconciliation précédente.

[Table complète](hg.csv) pour les deux stratégies. Les GET portent sur 72 s, les intervalles comprennent les bornes corroborées adjacentes. Les cumuls en ns ne concernent que les dépassements reliés. La somme vide vaut 0. Un intervalle non relié reste décompté au-delà de τ.

## Changement de stratégie isolé

La réserve de 250 ms correspond à un pas de sonde. Elle est exploratoire et ne garantit pas la ponctualité des résultats. Les quatre sources High conservent leur cadence. Les quatre Low sont rappelées 250 ms avant τ. Pour financer ces appels, on allonge légèrement la période des quatre Medium et on arrondit vers le haut à la nanoseconde. La somme des inverses des périodes Medium et Low ne dépasse pas sa valeur initiale. Il faut donc vérifier aussi une éventuelle dégradation des Medium.

| Budget | τ inchangé | High | Medium | Low |
|---|---:|---:|---:|---:|
| 120 | 9 s | 4,5 s | 6,116504855 s | 8,75 s |
| 180 | 6 s | 3 s | 4,119402986 s | 5,75 s |

Le [patch](adaptive88.patch) s’applique après `hc/extend.py` dans une copie jetable. Le plan, le cache LastCheckedAt et le RequeueAfter du réconciliateur utilisent le même intervalle. Seul l’audit Adaptive natif à douze cibles du namespace HC validé est éligible. Les périodes d’Uniform, les voies de contrôle et les opérations actives restent inchangées. Le budget est une fréquence théorique en régime normal. Les retries, les fenêtres courtes et les opérations en vol interdisent d’en déduire un plafond strict des GET.

La première variante, fondée sur les intervalles seuls, échouait au contrôle de saturation à 120 GET/min. Un Low n’obtenait que 48 départs en douze minutes, sous le minimum de régression de 50. La variante finale sert en priorité la tentative la plus ancienne parmi les objets déjà à τ et éligibles. Elle conserve le backoff sur erreur et interdit le rattrapage simultané d’une même cible. La dernière tentative ne prouve pas une lecture réussie.

## Tests et limites

[Reçu de compilation et de tests](verification.txt). Le test du contrôleur emploie les signatures Ed25519 de la fixture locale et un client Kubernetes en mémoire. La file Go est testée avec un temps déterministe, douze cibles, un seul travailleur et 1 ms de retard au réveil. Voici les intervalles entre **départs simulés**, à distinguer du diagnostic sur fins de GET réelles.

| Budget | Travail par cible | Dépassements Low avec les règles HG | Avec la variante | Maximum avec la variante |
|---|---:|---:|---:|---:|
| 120 | 80 ms | 316/316 | 0/328 | 8,961 s |
| 180 | 80 ms | 476/476 | 0/497 | 5,933 s |
| 120 | 1 s | 188/188 | 236/236 | 12 s |
| 180 | 1 s | 215/215 | 236/236 | 12 s |

Avec une seconde de traitement par cible, 12 cibles sur un seul travailleur ne peuvent toutes être servies en 6 ou 9 s. La rotation observée sert chaque cible 60 fois. Elle sacrifie la préférence High en surcharge et ne démontre ni fraîcheur garantie ni absence de famine en présence de pannes.

## Reproduction locale

Linux amd64, Python 3.10+, Git, Go 1.27.5. Depuis ce dossier, le constructeur assemble une copie privée éphémère des sources épinglées. Les objets Git manquants sont lus depuis la référence publique et contrôlés. Les modules sont verrouillés par go.sum. Le binaire HG reconstruit correspond octet pour octet au SHA-256 publié. Le nouveau binaire a son propre SHA-256. Aucun déploiement ne fait partie de ces commandes.

```bash
set -euo pipefail
sha256sum --quiet -c SHA256SUMS
python3 -I -B audit.py | cmp - hg.csv
python3 -I -B build.py
```

Pour exporter uniquement le binaire corrigé, définir `OUTPUT` sur un nouveau chemin absolu accessible en écriture et exécuter `python3 -I -B build.py variant`. Toute mesure ultérieure exige une strate distincte, une nouvelle identité d’image et un lecteur indépendant utilisant ces périodes. Ne pas utiliser les empreintes des binaires historiques pour la variante.
