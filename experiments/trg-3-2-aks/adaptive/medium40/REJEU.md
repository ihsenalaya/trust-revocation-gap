# Reproduire les contrôles de la variante I

Utiliser le dépôt complet, dans `experiments/trg-3-2-aks/adaptive/medium40`, avec Python 3. Les commandes suivantes ne démarrent aucun calcul Azure.

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB replay.py
python3 -IB queue_check.py
python3 -IB tests.py
```

[replay.py](replay.py) utilise le lecteur H épinglé, en séparant les identités de la variante I. La fonction de calcul des bornes, les critères de fraîcheur et de budget et les contrôles des événements restent ceux du parent. Chaque CSV contient trois priorités et les six versions HG, E, F, G, H et I sur le même stimulus. Les lignes High portent aussi les coûts globaux du bras. Les cellules vides sont sans objet ou sans mesure. Les limites de mesure sont en ns sauf indication contraire. Les différences sont orientées I moins la version de la ligne. Les moyennes des délais de détection sont restreintes à 30 s. Les bornes d’écriture proviennent du PUT apparié par événement et version de ressource.

[queue_check.py](queue_check.py) utilise les horaires relatifs du même processus, en ns. Chaque ligne représente un GET. L’ordre, les créneaux, la non-concurrence et les échéances par créneau sont vérifiés sur toute la trace. La somme des attentes Medium après le premier tour provient des durées monotones du contrôleur. La colonne `max_clock_difference_ns` donne l’écart maximal entre cette mesure par consultation et la soustraction des dates de répartition et d’échéance. Le chevauchement est l’intersection entre l’attente de chaque tâche Medium et l’intervalle entre l’entrée dans le collecteur Low et le feu vert du limiteur. Plusieurs cibles Medium peuvent attendre simultanément. Pour les colonnes `low_due_before_floor` et `low_dispatched_before_floor`, la borne inférieure est le feu vert du GET précédent plus 8 600 ms moins 50 ms. Le limiteur place sa garde après le retour des en-têtes, donc au plus tôt à cette borne une fois la préparation déduite. Les intervalles de la fenêtre nominale sont rapprochés par cible des GET corroborés, y compris les deux bords. La décomposition de la file étudie également tous les tours suivants de la trace. Ces sommes ne représentent ni une durée d’indisponibilité du cluster ni exclusivement le temps de sommeil du limiteur.

## Construction du binaire testé

Utiliser le checkout AKS 3.1 épinglé selon [la chaîne de compilation H](../hg07/minimum/README.md), les objets Git locaux et les dépendances Go en cache. `AKS31` désigne le chemin absolu vers `experiments/trg-3-1-aks` de ce checkout et `DEST` un répertoire privé neuf. La commande reproduit le test des sources, les contrôles Go et le binaire Linux amd64 en Go 1.27.5.

```sh
mkdir "$DEST"
cp Dockerfile "$DEST/"
OUTPUT="$DEST/adaptive88i" python3 -IB build.py "$AKS31"
echo "$(cat binary.sha256)  $DEST/adaptive88i" | sha256sum -c -
```

L’image est construite dans ACR à partir de ces deux fichiers, avec l’argument de construction `REGISTRY` du laboratoire. Le digest réellement mesuré est épinglé dans [replay.py](replay.py) et dans le [plan](PLAN.md). Le manifeste hérite des binaires du parent, vérifiés en plus du nouveau binaire lors de l’exécution. Le changement de cadence d’exécution est apporté par [overlay.py](overlay.py). Le plan des périodes n’est pas modifié.

## Archives privées

`WORK` est le répertoire privé contenant les sous-répertoires `git`, `ah39` et `ai40`. Les deux arborescences de lecture de chaque session sont `copy0/a88/<run>` et `copy1/a88/<run>`. À partir de ces arborescences et des répertoires de rendu absents, effectuer les contrôles suivants.

```sh
DIGEST=sha256:352dd1b885ab0399e146a8a6e134280f5a923a594d7b226c9b8ba8754df61fe9
for b in h07 h09
do
  python3 -IB prepare_i.py "$b" "$AKS31" "$WORK/ai40/a32i${b#h0}" "$DIGEST"
  python3 -IB replay.py --block "$b" --work "$WORK/ai40"
done
python3 -IB queue_check.py --work "$WORK"
```

Le rendu fournit `New-A32IManifest` et `Test-A32IReplicaPair`. L’exécution réutilise le lanceur du parent, les rangs 39 et 43, et de nouveaux identifiants. Le rejeu complet exige les deux copies et les pièces de signature privées. Les fichiers publics permettent de contrôler les agrégats, les intervalles et les fenêtres glissantes, sans reconstituer ces pièces privées. Les tests de rejet opèrent en mémoire sur des copies.
