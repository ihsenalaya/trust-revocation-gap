# Adaptive88E — anticipation des contrôles de fraîcheur

## Diagnostic de D

Le rapport relu de h05 concerne le stimulus p5v3-180-26. Sur 72 s, les 209 GET correspondent à 209 requêtes distinctes et 209 lectures terminées. Aucune erreur source n'est rapportée. La trace complète contient 242 lectures. Ses pics sont de 180 GET sur 60 s et de 216 GET sur 72 s. Les sept lectures d'écart avec le plafond sur les 72 s nominales ne constituent donc pas une réserve utilisable librement. Les 1 045 appels Kubernetes de la fenêtre comprennent 209 réponses 404 attendues du sélecteur d'injection absent. Aucune autre erreur Kubernetes n'est comptée.

Le lecteur HG calcule la fraîcheur sur les **fins de lecture corroborées** par cible, avec une observation de bord de chaque côté de la fenêtre lorsque disponible. Les 53 intervalles Low incluent 49 GET nominaux pour 4 cibles. Les 53 intervalles sont appariés. Deux dépassent 6 s, à 6,068727947 s et 6,132623967 s. Le second est le maximum publié. Le premier se déduit exactement de l'excès cumulé des deux. High et Medium n'ont aucun dépassement sur respectivement 96 et 72 intervalles. Les 12 retraits ont été détectés.

| Séparation des termes sur les deux intervalles Low tardifs | Total en ms |
| --- | ---: |
| Marge de la période programmée par rapport à τ | −500 |
| Attente au-delà des deux échéances de la file | +416,080111 |
| Variation du temps entre départ du travail et début du GET | +285,292606 à +285,293948 |
| Variation de durée du GET | −0,000182 |
| Résidu d'horodatage, borne appariée en sens inverse | −0,021963 à −0,020621 |
| Dépassement net cumulé | **+201,351914** |

Les délais se cumulent avant le GET. Chacun aurait tenu en retranchant arithmétiquement sa seule attente, toutes choses égales. Un seul des deux départs avait plusieurs candidats prêts. Modifier seulement l'ordre de la file ne suffirait donc pas à expliquer la correction des deux. Le rapport agrégé ne départage pas le temps de préparation, le limiteur Kubernetes, les lectures API et l'ordonnancement système. Il ne prouve aucun goulot causal.

`diagnose.py` vérifie l'empreinte du rapport D et recalcule ce bilan. Le rapport doit d'abord provenir du rejeu privé des deux copies. Aucune archive privée n'est fournie ici.

## Modification limitée à E

Un seul travailleur natif Adaptive, 12 cibles, 4 par classe, 72 s mesurées, mêmes budgets, mêmes stimuli et τ. La configuration signée et les seuils de l'ATA ne changent pas. La variante réserve 430 ms à Low pour 180 GET/min et 390 ms pour 120 GET/min. High conserve son calendrier. Medium compense l'augmentation de fréquence de Low. Les périodes ci-dessous sont en millisecondes.

| Budget | τ en s | High | Medium | Low | Écarts minimaux High / Medium / Low | Moyenne nominale D → E en GET/min |
| ---: | ---: | ---: | ---: | ---: | --- | ---: |
| 180 | 6 | 3 050 | 4 460 | 5 570 | 3 010 / 4 300 / 5 560 | 175,6001 → 175,5882 |
| 120 | 9 | 4 550 | 6 840 | 8 610 | 4 510 / 6 700 / 8 600 | 115,7314 → 115,7095 |

La file garde les protections de démarrage et de dépassement de τ. Entre candidats **déjà éligibles**, elle préfère le plus ancien départ précédent, donc la plus proche échéance de fraîcheur estimée à partir des départs. Le dernier départ est une approximation de la fin de lecture. Aucun travail déjà en cours n'est interrompu. Les tentatives en attente de reprise ne deviennent jamais éligibles plus tôt. Le coût de sélection reste un parcours des 12 cibles. Pas de GET auxiliaire, de nouveau chronomètre ni de second travailleur.

La plus grande prolongation observée sur h05-D était de 382,623967 ms au-delà de la période Low. La marge de 430 ms laisse 47,376033 ms dans ce calcul à surcoût inchangé. Il ne prédit pas la chronologie d'un nouvel essai. Une reprise, une variation de latence ou un regroupement des travaux peuvent encore produire un dépassement. La temporisation par cible de D reste active après retour HTTP, y compris si l'appel a échoué. Les plafonds par fenêtres semi-ouvertes sont donc inchangés sous les hypothèses du contrôle D. Pour chaque largeur W, sommer quatre fois le plafond entier de W divisé par l'écart minimum de chaque classe. À 180 GET/min on obtient 180 et 216. À 120 on obtient 120 et 144. La vérification sur la trace complète reste indispensable.

## Reproduction

Depuis ce dossier, définir AKS_ROOT sur la racine AKS 3.1. Le build Linux local requiert les objets Git épinglés et le cache Go 1.27.5. Il se fait sans récupération distante. Les tests à temps virtuel vérifient la file et le cas de surcharge. Ils ne constituent pas une mesure de terrain.

```sh
python3 -I -B diagnose.py "$RAPPORT_D_H05"
python3 -I -B build.py "$AKS_ROOT"
python3 -I -B test_advance.py "$AKS_ROOT"
python3 -I -B context.py --aks-root "$AKS_ROOT" --dest "$CONTEXT"
az acr build --registry "$ACR" --image "trg/adaptive88e:$TAG" --build-arg "REGISTRY=$REGISTRY" "$CONTEXT"
python3 -I -B prepare.py --aks-root "$AKS_ROOT" --dest "$DEST" --digest "$IMAGE_DIGEST"
```

CONTEXT et DEST sont des chemins neufs. L'image doit être celle d'E référencée par le digest du manifeste effectivement publié. La préparation garde les vérifications des binaires antérieurs et vérifie aussi l'exécutable /adaptive88e. Les chemins construits dans DEST restent privés.

## Vérification en six blocs

Charger render.ps1 de DEST. Exécuter h05 à h10 dans cet ordre sur les mêmes cibles, un seul bras à la fois, sans injection de délai. Leurs rangs techniques sont 38, 40, 39, 41, 43 et 42. Vérifier la vacance des objets du rang, notamment après D. Utiliser New-A32EManifest, puis Test-A32EReplicaPair, puis cleanup.py du même rendu sur les copies vérifiées. Respecter les contrôles d'identité du nettoyage. Identifiants de dépôt `a88/a32e-hNN-AA`. Conserver chaque tentative, y compris défavorable. Une reprise est limitée à un incident technique documenté.

```sh
python3 -I -B "$DEST/table.py" "$RESULTS"/h*.json
python3 -I -B "$DEST/compare.py" --aks-root "$AKS_ROOT" "$RESULTS"/h*.json
python3 -I -B series.py --aks-root "$AKS_ROOT" --digest "$IMAGE_DIGEST" "$RESULTS"/h*.json
```

Fournir six rapports vérifiés dans l'ordre h05 à h10. Le dernier script contrôle leur couverture et compare les données avec les mêmes références HG que le lecteur généré. Conserver séparément les dépassements de τ par classe et les bords censurés, les détections, les pics glissants sur toute la trace, les coûts en appels API, CPU et RSS. Un rapport relu peut établir un résultat défavorable. Une absence de données n'est jamais un zéro. Le rapport ne vaut pas preuve de délai d'application. Ces contrôles exploratoires ne s'ajoutent pas aux 88 essais initiaux.
