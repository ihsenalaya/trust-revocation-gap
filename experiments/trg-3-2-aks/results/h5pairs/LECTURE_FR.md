# Quarantaine HTTP sur AKS · TRG 3.2 et NeuVector

**Les deux configurations ont interrompu les requêtes distantes et rétabli le service dans les six paires avec retrait.** L’écart le plus net concerne la sonde de santé locale de la cible. TRG l’a maintenue dans les six essais. La quarantaine NeuVector a aussi interrompu cette sonde dans les six essais. Ce résultat répond au critère de sélectivité du banc. Une quarantaine générale peut avoir pour objectif de bloquer davantage de flux.

## Ce que chaque paire montre

Sur deux nœuds, le plan compare trois retraits intra-nœud, trois inter-nœuds et deux témoins sans retrait (04 et 06). Les deux bras successifs emploient les mêmes images au sein de chaque paire. TRG passe en premier quatre fois, NeuVector quatre fois. Les éditions restent distinguées, y compris les [reprises techniques du rang 08](../../neuvector/http05/retry/rescue8/README.md). Les décomptes descriptifs ci-dessous additionnent des créneaux, sans assimiler les requêtes répétées à des expériences indépendantes. Les [médianes par édition, placement et signal](SYNTHESE_FR.md) et les [différences par paire en nanosecondes](paired.csv) permettent de vérifier chaque contraste.

| Mesure sur les six retraits | TRG 3.2 | NeuVector |
|---|---:|---:|
| Succès distants dans les 60 s suivant le signal planifié | 32/1 440 | 70/1 440 |
| Dont succès sur les requêtes commencées avec certitude après la décision | 13/1 421 | 56/1 426 |
| Dernière réponse réussie après décision, bornes extrêmes (ms) | 205 à 690 | 1 760 à 2 395 |
| Premier des cinq échecs consécutifs après décision (ms) | 635 à 1 117 | 2 189 à 2 825 |
| Cinquième échec après décision (ms) | 1 636 à 2 117 | 3 189 à 3 824 |
| Essais avec un succès après confirmation et avant la fin de la fenêtre centrale | 0/6 | 0/6 |
| Santé locale de la cible sur 80 s | 1 920/1 920 | 456/1 920 |
| Requêtes réussies sur la cible dans les 15 s suivant le signal de retour | 299/360 | 134/360 |
| Retour confirmé par cinq succès, depuis la décision de réautorisation (ms) | 1 524 à 2 649 | 7 590 à 10 833 |
| Verdict complet favorable sous retrait | 6/6 | 0/6 |

Sur les deux témoins sans retrait, chaque configuration a servi 480/480 requêtes distantes centrales. Sur l’ensemble des huit paires, les deux flux de contrôle non ciblés ont chacun réussi 2 560/2 560 requêtes par configuration. La sonde locale de la cible, distincte de ces deux témoins, explique les six verdicts défavorables de NeuVector. Le verdict HTTP05 ne comprend pas l’objectif secondaire d’une seconde. TRG le respecte pour le premier échec de la série stable sur 5/6 retraits. Le rang 05 dépasse cette cible, avec une borne de 1 096 à 1 117 ms.

### Décomposition des délais

Les deux fractions de chaque case suivent l’ordre TRG puis NeuVector. Les écarts, en ms, sont calculés dans chaque paire par soustraction des bornes opposées, NeuVector moins TRG. Ils sont arrondis vers l’extérieur. Un tiret indique une mesure inapplicable. Les intervalles décrivent l’incertitude temporelle et ne sont pas des intervalles de confiance.

| Paire | Édition et placement | Succès après décision | Santé locale | Δ décision à commande | Δ commande à confirmation | Δ premier échec stable | Δ rétablissement confirmé |
|---|---|---|---|---:|---:|---:|---:|
| [01](../nominal05r/h5r-01.csv) | H5R · inter | 2/236 · 8/236 | 320/320 · 75/320 | [1331, 1372] | [-37, 44] | [1333, 1374] | [5938, 5979] |
| [02](../nominal05m/h5m-02.csv) | H5M · intra | 3/238 · 9/238 | 320/320 · 72/320 | [1270, 1311] | [197, 278] | [1506, 1547] | [8481, 8522] |
| [03](../nominal05/h5-03.csv) | H5 · inter | 2/236 · 10/238 | 320/320 · 78/320 | [1650, 1691] | [228, 309] | [1919, 1960] | [7846, 7887] |
| [04](../nominal05/h5-04.csv) | H5 · intra | — · — | 320/320 · 320/320 | — | — | — | — |
| [05](../nominal05/h5-05.csv) | H5 · inter | 3/238 · 9/238 | 320/320 · 77/320 | [1439, 1480] | [-48, 33] | [1431, 1472] | [7862, 7903] |
| [06](../nominal05/h5-06.csv) | H5 · inter | — · — | 320/320 · 320/320 | — | — | — | — |
| [07](../nominal05/h5-07.csv) | H5 · intra | 2/237 · 10/238 | 320/320 · 80/320 | [1768, 1809] | [72, 153] | [1880, 1921] | [6045, 6086] |
| [08](../nominal05r/h5r-08.csv) | H5R · intra | 1/236 · 10/238 | 320/320 · 74/320 | [1784, 1825] | [259, 340] | [2085, 2126] | [5974, 6015] |

Du signal planifié à la décision signée, les bornes extrêmes vont de 324 à 856 ms pour TRG et de 366 à 1 002 ms pour NeuVector. Les écarts appariés incluent des valeurs négatives et positives. Le principal décalage se situe ensuite avant la commande. Le jalon TRG est la réception par l’agent. Celui de NeuVector est l’intention du pont d’émettre la requête PATCH. La différence de ces durées va de +1 270 à +1 825 ms. Après ces jalons distincts, l’écart jusqu’au cinquième échec se situe entre −48 et +340 ms selon la paire.

Dans H5-Pool, les deux premiers relevés de sécurité du pont prennent ensemble de 454 à 767 ms environ et la recherche NeuVector de 273 à 413 ms. Le pont fait aussi une relecture après commande. Les durées incluent les échanges avec le plan de gestion. La réutilisation effective des connexions TLS n’a pas été comptée. Le gain de bout en bout ne peut être attribué au seul filtre noyau ou à la seule optimisation du transport. Aucun verdict HTTP individuel n’identifie directement le point de rejet du paquet.

## Observation et coûts

Les contrôles vérifient 161 relevés par bras, espacés de 500 ms. Le tableau compte ceux où le mécanisme concerné signale un refus ou une quarantaine. Le lecteur vérifie l’exclusivité dans les états observés. Cette fréquence ne permet pas d’exclure des transitions entre deux lectures ni de dénombrer les paquets perdus. Les métriques de ressources sont intégrées sur 80 s. Le temps CPU du pont fait déjà partie du total NeuVector.

| Paire | Relevés actifs TRG / NV sur 161 chacun | CPU TRG (s) | CPU NV (s) | Δ CPU (s) | Pont (s) | Pic RSS TRG (Mio) | Pic RSS NV (Mio) | Δ RSS (Mio) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 01 | 121 / 123 | 1,140 | 46,210 | 45,070 | 0,040 | 54,4 | 1400,2 | 1345,8 |
| 02 | 124 / 124 | 1,080 | 45,080 | 44,000 | 0,040 | 54,6 | 1418,8 | 1364,2 |
| 03 | 123 / 121 | 1,060 | 36,920 | 35,860 | 0,050 | 53,2 | 1349,3 | 1296,1 |
| 04 | 0 / 0 | 1,240 | 37,880 | 36,640 | 0,000 | 54,0 | 1365,0 | 1311,0 |
| 05 | 122 / 121 | 1,180 | 36,900 | 35,720 | 0,050 | 53,7 | 1368,8 | 1315,1 |
| 06 | 0 / 0 | 1,230 | 33,670 | 32,440 | 0,000 | 54,0 | 1345,7 | 1291,6 |
| 07 | 121 / 120 | 1,040 | 36,200 | 35,160 | 0,040 | 54,5 | 1338,1 | 1283,7 |
| 08 | 122 / 123 | 1,170 | 36,790 | 35,620 | 0,050 | 53,9 | 1369,4 | 1315,5 |

TRG inclut le processus de décision et la cible instrumentée avec agent embarqué. NeuVector inclut le processus de décision, le contrôleur, les deux Enforcers et le pont, hors application cible. Le proxy de gestion reste hors mesure. Les témoins 04 et 06 montrent un coût de fond élevé pour le périmètre NeuVector. Les différences de périmètre empêchent d’estimer ici le coût marginal propre à chaque mécanisme, le surcoût isolé du monitoring ou un rapport universel de performances.

## Reproduire les décomptes

Depuis `experiments/trg-3-2-aks`, le [lecteur des paires](paired.py) contrôle la correspondance des empreintes de capture, des images et des délais. Le [second calcul](raw_counts.py) compare les deux relectures privées et recompte directement les quatre flux des journaux, sans utiliser le verdict. Sur 16 captures distinctes, les 20 480 créneaux concordent. Les signatures complètes nécessitent les archives privées.

```sh
python3 -I -B results/h5pairs/bilan.py --final --check
python3 -I -B results/h5pairs/paired.py --check
python3 -I -B results/h5pairs/test_bilan.py
# Avec les copies privées uniquement
python3 -I -B results/h5pairs/raw_counts.py "$CAPTURES"
```
