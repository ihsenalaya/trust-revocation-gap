# Rejeu des vérifications Medium

À partir du dépôt Git complet, se placer dans `experiments/trg-3-2-aks/adaptive/medium39`. Le rejeu public utilise Python 3, le lecteur du [parent G](../hg07/report.py) et les tableaux épinglés [h07](../../results/hg07/h07.csv) et [h09](../../results/hg07/h09.csv). Les mesures témoins de chaque bras sont réutilisées une seule fois par stimulus.

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB compare.py
python3 -IB windows.py
python3 -IB diagnostic.py
```

Le troisième lecteur recalcule les écarts secondaires de PUT et la décomposition de la cadence, en utilisant les projections de référence h07 et h09. La vérification privée demande aussi les archives sources des versions antérieures dans leurs emplacements de collecte.

Le premier lecteur contrôle les identités de campagne et de version, recalcule les bornes par événement et les horizons de détection et rapproche les agrégats des traces. Le second contrôle les GET source sur la trace entière, préchauffage et fin d'observation inclus. Les instants sont relatifs à la fenêtre nominale. Les pics concernent toutes les fenêtres glissantes semi-ouvertes de 60 et 72 secondes. Les intervalles de fraîcheur sont mesurés entre les fins de GET corroborées pour le même artefact, y compris les intervalles traversant les bords. La tolérance de 200 ms du rapprochement avec les statuts est celle du lecteur historique. La limite τ reste 9 s. Les appels Kubernetes ont un compteur séparé.

Les trois lignes de classes par version indiquent quatre retraits chacune. Les coûts globaux, les signatures et les empreintes n'apparaissent que sur High pour éviter leur triple comptage. Un champ vide est absent ou sans objet. Les bornes sont en nanosecondes et les différences sont orientées H moins la version indiquée sur la ligne. Le champ `direction` vaut `faster` quand H est plus rapide, `slower` quand H est plus lent et `uncertain` si l'intervalle contient zéro.

## Vérification avec les archives privées

Le [mode de construction H](../hg07/minimum/README.md) et ses sources sont inchangés. Depuis le répertoire de la livraison, utiliser le checkout 3.1 AKS épinglé par le parent. Pour les vérifications privées, `WORK` est le répertoire isolé et `AKS31=$WORK/git/experiments/trg-3-1-aks`. Les destinations de préparation doivent être neuves.

```sh
DIGEST=sha256:66b63444133d92dca2c4a071ea944da3fc36554e4d59c20f26f7a83a29543ebb
python3 -IB ../hg07/minimum/build.py "$AKS31"
python3 -IB ../hg07/minimum/prepare.py --aks-root "$AKS31" --dest "$WORK/a32h1" --digest "$DIGEST"
python3 -IB prepare09.py --aks-root "$AKS31" --dest "$WORK/ah39/a32h9" --digest "$DIGEST"
```

Chaque rendu fournit `New-A32HManifest` et `Test-A32HReplicaPair`. Les lectures des deux copies Azure sont placées dans `$WORK/ah39/copy{0,1}/a88/<run>/` en préservant les octets. L'identité du Pod, les clés de test, les signatures, l'horloge, l'exécutable, les changements de statut, les accès source et la provenance nécessitent ces traces privées. Avant la projection, le lecteur exige la concordance des deux archives et de leurs reçus. Le nettoyage utilise `cleanup.py` sur ces mêmes copies, avec préconditions de propriété, UID et version. L'export public ne donne aucun accès au cluster ni aux stockages.

```sh
python3 -IB windows.py --work "$WORK/ah39" --block h07
python3 -IB windows.py --work "$WORK/ah39" --block h09
python3 -IB diagnostic.py --work "$WORK"
```

Dans une copie sans les deux CSV comparatifs, `python3 -IB compare.py --generate` les reconstitue depuis les JSON d'export. Le rejeu public ne vérifie pas lui-même les signatures privées ni l'origine de la corroboration. Un changement des horodatages relatifs doit être confronté aux empreintes et aux archives d'origine.
