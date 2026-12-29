# P5 · Une priorité utile, une garantie trop forte

[Contrastes](out/contrastes.csv) · [Distributions et intervalles de consultation](out/distribution.csv) · [Décisions par paire](out/paires.csv) · [Comptes des 120 bras](out/cout.csv)

## Nouvelle lecture des traces historiques

Les 60 paires comportent chacune deux bras de 72 s, avec la même trace de douze changements. La [projection privée](project.py) valide les empreintes des fichiers, décompresse le journal et vérifie 2 880 enregistrements signés, v1 et v2 pour chacun des 1 440 événements. Elle exige des lectures conformes aux preuves, l’identité de tentative, le même opérateur aux deux relevés, les générations et les UID stables. La signature vérifie le contenu de la source, pas l’exactitude physique des horloges. [Les lignes publiques](series.csv) conservent les positions des appels et scans et les nanosecondes relatives à la fin du relevé initial. La jointure avec evidence/pairs.csv et evidence/Attempts.csv est donnée par design et stratégie dans [cout.csv](out/cout.csv). Les trois invalidités historiques de P5 restent dans le registre parent.

[Le rejeu indépendant](equity.py) soustrait en croix les bornes du POST et des lectures. Pour l’API, le début du dernier scan TRUSTED et la fin du premier scan REVOKED encadrent la détection. Pour la source, on utilise le premier GET ayant effectivement retourné v2. Le résidu entre lecture et état reste borné à zéro par le bas. Il ne date pas la fin de la vérification cryptographique. Les médianes de phases ne s’additionnent pas. Les bornes API reproduisent les 1 440 lignes antérieures, sans substituer les horodatages de PUT. Le filtre de sensibilité sur les désaccords UTC est conservé dans le parent.

## 180 GET/min, effet Adaptive moins Uniform en secondes

Chaque résultat agrège quatre événements de même classe par bras, puis 30 différences appariées. Un signe négatif favorise Adaptive. Les IC descriptifs utilisent 5 000 rééchantillonnages de paires entières, graine 20261229, avec les quantiles 2,5 % des bornes basses et 97,5 % des bornes hautes. Ils ne corrigent pas les examens exploratoires multiples.

| Pondération | Lecture v2, bornes de la moyenne | État API, bornes de la moyenne | Enveloppe bootstrap 95 % API |
|---|---:|---:|---:|
| High | −0,685 à −0,665 | −0,936 à −0,405 | −1,136 à −0,199 |
| Medium | +0,017 à +0,036 | −0,246 à +0,285 | −0,400 à +0,463 |
| Low | +0,766 à +0,787 | +0,505 à +1,035 | +0,158 à +1,355 |
| Égale | +0,033 à +0,052 | −0,226 à +0,305 | −0,381 à +0,452 |
| 60 / 30 / 10 | −0,330 à −0,310 | −0,585 à −0,054 | −0,728 à +0,089 |

Les écarts High et Low apparaissent dès la lecture. Les intervalles des écarts résiduels entre lecture et API recouvrent tous zéro. La moyenne High est certainement meilleure et la moyenne Low certainement pire dans **les mêmes 14 paires sur 30**. En excluant la paire avec reprise, les moyennes gardent leur signe. Sur 29 paires, 21 favorisent certainement High, 19 défavorisent certainement Low et 14 montrent les deux effets. Les sous-groupes par ordre sont descriptifs. Une préférence 60 / 30 / 10 favorise le temps moyen de lecture, dont l’enveloppe va de −0,468 à −0,167 s. L’enveloppe API pondérée inclut zéro.

**Risque de queue.** À 180, 14 à 20 des 120 événements Low d’Adaptive dépassent cinq secondes, répartis sur 13 à 15 des 30 paires, contre 0/120 pour Uniform. Au total les 1 440 événements ont une borne haute à dix secondes ou moins. Cela ne couvre ni des périodes plus longues, ni des flux continus d’événements. Les quantiles de délai sont des statistiques d’événements au rang supérieur, sans les traiter comme réplications indépendantes.

**Fraîcheur.** Les 1 316 écarts entre débuts de GET Low Adaptive entièrement intérieurs à la fenêtre au sens des deux départs dépassent tous 6 s. Leur maximum vaut 6,292 s. Pour Low Uniform, les 2 036 intervalles correspondants dépassent tous 4 s, le maximum vaut 4,057 s. Les intervalles aux bords ne sont pas inclus dans ce compte, qui diffère donc du compte étendu du parent. L’instrument mesure le passage de la requête à la source. Il ne date pas toutes les décisions internes.

## Coût et réglages

À 180, les 6 458 GET Adaptive et 6 470 Uniform passent le critère agrégé, avec 60/60 compteurs rapprochés. La paire 180-20 reste à 204 contre 209, soit 2,421 % par rapport à la moyenne des deux coûts. Les lectures High passent de 2 157 à 2 868, Low de 2 156 à 1 436. À 120, les 4 320 contre 4 318 masquent la discordance 120-24 Uniform, 142 départs nominaux pour 143 incréments. Le GET supplémentaire démarre hors fenêtre avant le relevé final. Le rapprochement secondaire 143/143 ne rétablit pas la condition nominale. L’égalité de coût à 120 reste non établie.

Dans le contrôleur mesuré, l’argument de volatilité observée est nul. Le code calcule un intervalle dû, compare l’échéance lors de la réconciliation, puis renvoie RequeueAfter après le travail et la mise à jour du statut. Voir internal/controller/artifacttrustassessment_controller.go et internal/scheduling/scheduling.go de 796b068 et controller-runtime v0.17.0, pkg/internal/controller/controller.go, ligne 337. Un maximum sur l’intervalle calculé ne garantit pas un maximum entre GET effectifs.

Le [test Go](contradiction_test.go) applique NextDue natif à quatre sujets par classe. Avec plafond dégradé 6 s et τ commun 4 s, la demande théorique vaut 180/min pour Uniform, 200 pour Adaptive (intervalles 3/4/4 s). Avec τ commun 6 s, elle vaut 120 contre 180. Les paramètres natifs 4/6 égalisent la demande moyenne idéale en modifiant à la fois la stratégie et τ. Un plafond commun de 180 ne fournit que 12 créneaux par quatre secondes. Servir chacun des 12 sujets une fois les utilise tous. Une cadence High plus rapide impose de retarder au moins une autre lecture ou de dépasser le budget. Les huit cas de calcul figurent dans [le reçu Go](calcul.txt). Aucune durée de terrain n’en est déduite.

## Contre-épreuve sur la variante 3.0

Dans budget/scheduler.py, un créneau périmé est volontairement perdu. Dans un [test isolé](test_budget.py), le démarrage du premier crédit à +400 ms sur la roue 180 entraîne **539 appels simulés**, même si la dernière ligne issued annonce expected=540. Ce champ indique le plan et n’atteste pas le nombre envoyé. Le [lecteur additionnel](ledger.py) refuse cette séquence, exige chaque index une fois, les identifiants de requête et de processus, la cadence et la concordance avec une seconde source et ses compteurs. Les contrôles d’identité de cible et de fenêtre restent nécessaires. Aucun incident historique n’est imputé à cette roue, absente des essais natifs. Elle définit une allocation fixe. Même à τ commun, elle ne constituerait pas une exécution de NextDue Adaptive natif.
