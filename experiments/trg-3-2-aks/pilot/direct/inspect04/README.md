# C04, inventaire après interruption et retrait limité des accès

Le pilote C04 a conservé le journal de C02. Son archive d’échec montre la porte d’initialisation en cours après une première sortie 1, le conteneur applicatif en attente sans ID et dix entrées `sync.acquire errno=1` avec marqueur refusé. L’agent et le Pod de maintenance sont encore en phase Running dans l'instantané précédant la mise au repos. Le journal de retrait reçu séparément indique `retire.dead errno=0`. La condition qui lui correspond contrôle `Fstat`, le numéro d’inode et le nombre de liens. Elle est antérieure à la réouverture des objets eBPF. La trace ne tranche pas entre les trois prédicats. L’erreur d’acquisition ne désigne pas non plus un appel unique. La sonde ne demande aucune permission supplémentaire pour lever cette incertitude.

`cgroup-check.sh` exige une cible et un agent en fonctionnement. `withdraw_cgroup.py` attend une porte terminée en erreur et un répertoire vide. Ces deux cas diffèrent du présent arrêt. Aucun reçu de retrait natif n’est fabriqué.

## Recette privée

Générer seulement les fichiers des deux interventions dans un dossier neuf. Les sources parentes sont épinglées et demeurent intactes.

```bash
python3 -I -B test_inspect.py
python3 -I -B render.py --dest "$NOUVEAU"
```

Utiliser le seul contexte du laboratoire. Pour les deux appels ci-dessous, le tableau Bash `FICHIERS` contient des couples `--file chemin` pour `SHA256SUMS`, chacun des fichiers de l’archive d’échec énumérés dans ce manifeste, `retry.json` de C04 et `inspect_pins.py` produit ci-dessus. Contrôler les chemins locaux et leurs noms uniques avant le transfert. Le manifeste ne contient pas les deux sauvegardes. Renseigner `COPY_A_SHA256` et `COPY_B_SHA256` à partir des deux relectures distinctes de **SHA256SUMS**. Le nom DNS du registre est celui de l’image de diagnostic déjà utilisée dans le laboratoire. Utiliser uniquement des valeurs validées, aucun secret en argument.

```bash
az aks command invoke -g "$GROUPE" -n "$AKS" "${FICHIERS[@]}" --file "$NOUVEAU/inspect.sh" \
  --command "KUBE_SYSTEM_UID=$KUBE_SYSTEM_UID REGISTRY=$REGISTRY COPY_A_SHA256=$COPY_A_SHA256 COPY_B_SHA256=$COPY_B_SHA256 bash inspect.sh" \
  --output json > "$PRIVE/retour-inspection.json"
jq -er 'select(.exitCode==0)|.logs' "$PRIVE/retour-inspection.json" | jq -cse 'select(length==1)|.[0]' > "$PRIVE/inventory04.json"
```

L'inspection crée un Pod de lecture de 90 secondes au plus, sans jeton, sans privilège ajouté et avec trois montages de type Directory en lecture seule. La sonde lit les métadonnées des quatre entrées attendues sous le seul UID cible, deux fois à une seconde d’intervalle. Elle n’ouvre aucun fichier de données et n’invoque aucune opération BPF. La spécification du montage de cgroup du Pod de maintenance est contrôlée par l’API sans exécuter de programme dans ce Pod. Le constat Kubernetes exige zéro cible dans le namespace, un Deployment à zéro et l’absence de l’agent et du contrôleur. Le résultat ne renseigne ni le nombre de liens du cgroup, ni la présence de processus, ni le contenu ou le détachement des programmes.

Exiger `probe.retained_inventory_verified == true` et relire le reçu sur les deux comptes avant le retrait séparé des droits. Conserver toute autre issue comme diagnostic incomplet. Les variables `INSPECT_A_SHA256` et `INSPECT_B_SHA256` portent sur les octets relus de `inventory04.json`.

```bash
az aks command invoke -g "$GROUPE" -n "$AKS" "${FICHIERS[@]}" --file "$NOUVEAU/access.sh" --file "$PRIVE/inventory04.json" \
  --command "KUBE_SYSTEM_UID=$KUBE_SYSTEM_UID REGISTRY=$REGISTRY COPY_A_SHA256=$COPY_A_SHA256 COPY_B_SHA256=$COPY_B_SHA256 INSPECT_A_SHA256=$INSPECT_A_SHA256 INSPECT_B_SHA256=$INSPECT_B_SHA256 bash access.sh" \
  --output json > "$PRIVE/retour-acces.json"
jq -e '.exitCode==0' "$PRIVE/retour-acces.json"
```

La phase d'accès est une mutation Kubernetes explicite, distincte de l’inventaire. Elle reprend la procédure historique limitée par UID et resourceVersion pour retirer les Pods d’audit et de maintenance, le webhook, les droits nommés du pilote, puis constater le résultat. Le Deployment du webhook est réduit à zéro. Ni namespace, ni journal signé, ni état local, ni pin ne sont supprimés. Une erreur laisse l’accès correspondant à contrôler. La procédure ne délivre aucun reçu de détachement, ne qualifie aucun essai et n’autorise pas à réutiliser les anciens pins. Toute reprise doit cibler un nouvel UID et séparer les deux générations d'instrumentation.
