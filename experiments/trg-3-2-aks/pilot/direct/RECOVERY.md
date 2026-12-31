# Reprise technique C02 → C03

Les identifiants de campagne, les objets d’identité et la tentative expérimentale sont distincts. La tentative C03 est une reprise technique du démarrage interrompu C02 avant la première mesure. Sa portée signée reste celle de C02. Son archive privée doit être distincte des captures précédentes. Aucun échec antérieur n’est requalifié.

## Constater une absence d’initialisation

L’agent de retrait ordinaire requiert des liens identifiés, un bail et un marqueur. Si cette opération échoue, son échec ne prouve ni l’absence ni la présence des liens. Après retrait des producteurs par `withdraw.sh quiesce` et double vérification de la sauvegarde, `empty-check.sh` crée un unique Pod de lecture sans privilège BPF, sans jeton et sans écriture sur les trois répertoires hôte du pilote. Seuls des répertoires existants sont acceptés. Le contrôle lie l’échec initial à une tentative, un UID de cible, un nœud et un démarrage précis.

Depuis une extraction privée de la capture d’échec, fournir les mêmes variables que pour quiesce, le nom DNS du registre dans `REGISTRY`, et les fichiers `empty-check.sh` et `empty_check.py`. Archiver le reçu privé en deux copies et les relire avant la seconde commande.

```bash
bash empty-check.sh > empty.json
# Après vérification des deux copies et définition de EMPTY_A_SHA256 et EMPTY_B_SHA256.
bash empty-access.sh
```

La commande de retrait exige deux lectures identiques et le contrôle de vacance de la cible. Une entrée résiduelle inconnue dans le sous-arbre des pins ou du portail empêche le retrait. Le diagnostic n’énumère aucune clé, aucun autre répertoire hôte et aucun programme Cilium. Il ne prouve pas qu’un filtre a été attaché puis détaché. La procédure retire uniquement son Pod, le Pod de maintenance identifié et les accès temporaires contrôlés. Les répertoires et leurs données demeurent.

## Changement instrumental

Le chemin interne de bpffs devient `/trg32-pins` pour les deux processus. Le chemin hôte reste strictement le sous-répertoire du pilote. Le filtre, les paramètres réseau, les capacités et la décision restent inchangés. Le nouveau binaire donne des codes d’étape et des numéros d’erreur. Une valeur errno nulle signale l’absence de numéro exploitable. Le changement de chemin teste l’hypothèse d’une contrainte de montage du runtime. Un succès isolé après modification ne permet pas de lui attribuer la cause initiale.

```bash
python3 -I -B pinfix.py build --aks-root "$aks" --dest "$context"
```

Utiliser le seul contexte produit et son Dockerfile. Le mode render autonome de pinfix.py est réservé à un nouveau pilote indépendant. La reprise du pilote en place utilise exclusivement recovery.py.

## Reprendre la même autorité

Après retrait des accès et avant toute réactivation, placer dans un dossier privé neuf le settings.json et l’inventory.json de C02. Exécuter avec `KUBE_SYSTEM_UID` épinglé, puis archiver le préfixe actuel et vérifier ses deux copies. Ne pas traiter les traces plus anciennes comme un instantané à l’arrêt. Les renouvellements ont pu progresser entre la capture d’incident et l’arrêt des producteurs.

```bash
bash recovery-check.sh > prefix.json
python3 -I -B recovery.py --archive "$failure" --prefix prefix.json --empty "$receipt" \
    --agent "$image_pinned" --dest "$retry"
```

Le rendu refuse les régressions et signatures non vérifiables. Il exige l’identité d’origine et la concordance des objets locaux. Il n’importe aucune clé privée, ne renouvelle aucune signature et ne fabrique aucune décision. Les rôles temporaires sont redérivés depuis les mêmes sources. Le seul nouveau droit accordé est le rétablissement des autorisations strictement identiques après retrait.

Dans le dossier produit, après relecture des deux copies de prefix.json, définir `PREFIX_A_SHA256`, `PREFIX_B_SHA256` et `KUBE_SYSTEM_UID`. Lancer `bash start.sh` une seule fois. La réactivation des Deployments existants modifie seulement les réplicas, avec préconditions. Le journal est contrôlé à nouveau avant le démarrage du contrôleur. Toute décision d’accès exige une nouvelle génération signée. Une erreur laisse un reçu partiel à auditer et interdit de rejouer aveuglément le démarrage.

La suite utilise drive.sh puis capture.sh selon la recette principale. Conserver retry.json et prefix.json avec la capture. Depuis son extraction vierge, le lecteur `python3 -I -B recovery_verify.py "$retry" "$capture"` contrôle l’enchaînement des versions de ressources et signatures, la stabilité des identités et la présence d’une nouvelle autorisation puis d’un retrait. Il ne vérifie ni les effets réseau ni les bornes temporelles des sondes. La vérification des liens, des traces et des processus reste indépendante.

## Vérifications sans cluster

```bash
python3 -I -B test_empty.py
python3 -I -B test_pinfix.py
python3 -I -B test_recovery.py
shellcheck empty-check.sh empty-access.sh recovery-check.sh
```

Les fixtures synthétiques sont hors des acquisitions. Les fichiers d’état, les inventaires, les preuves et les reçus restent privés.
