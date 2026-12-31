# Deux contrôles séquentiels sur le journal conservé

Les tentatives `trg32-pilot-c-06` puis `trg32-pilot-c-07` sont distinctes et hors de la série C05. L’ordre est imposé. La portée du journal, les noms de ressources, les identités du Deployment, de l’ATA et des clés de signature restent ceux de `trg32-pilot-c-02`. L’identifiant de tentative figure dans `retry.json`, dans le plan des sondes, dans `TRG32_RUN`, dans les reçus de l’agent et dans le préfixe d’archivage des fragments. Le champ `retry_of` est nul et `continuation_of` désigne la tentative précédente. Chaque nouvelle session utilise un autre UID de Pod et le chemin de son propre cgroup.

Les deux pilotes emploient chacun un seul hôte. C06 reste sur le premier. C07 inverse les listes des deux hôtes, UID et démarrages, et ne modifie le placement des sept Deployments qu’à zéro réplique par test d’identité, de version, d’ancien placement et d’échelle. Une exécution des deux pilotes n’établit aucune latence inter-nœuds ni couverture complète du cluster.

## Lancement réservé au superviseur autorisé

Le répertoire des tâches et les sauvegardes sont privés, à l’extérieur du dépôt. Les dossiers `trg32-pilot-c-05-run`, `trg32-pilot-c-06-run` et `trg32-pilot-c-07-run` sont frères. Chaque dossier de destination doit être neuf. Les arguments par paire sont les empreintes des **deux relectures indépendantes** du même fichier, dans l’ordre `capture.tgz`, `snapshot.tar` et le reçu d’inventaire conservé, ou le reçu de retrait natif si le retrait a réussi. Le nom complet d’image fourni au rendu doit utiliser le même registre privé et le digest de l’agent Pending épinglé par le script. Les entrées et sorties privées ne doivent pas être publiées.

```sh
python3 -I -B resume.py seed --prior "$PRIOR" --dest "$DIR" --agent "$IMAGE" \
 --capture "$CA" "$CB" --snapshot "$SA" "$SB" --inventory "$IA" "$IB"
```

Transmettre uniquement `check.sh`, `settings.json`, `inventory.json` et `basis.json` au transport de commande. Exécuter `bash check.sh` avec `KUBE_SYSTEM_UID` épinglé. Enregistrer sa seule ligne JSON en privé sous `prefix.json` et la sauvegarder en double avant de poursuivre. Refuser toute divergence, tout Pod résiduel, tout journal non retiré, toute politique inattendue ou toute modification du plan précédent. Les preuves C05 de conservation des épingles ne démontrent ni leur retrait ni la disparition de leurs cgroups.

```sh
python3 -I -B resume.py bind --directory "$DIR" --prefix "$DIR/prefix.json"
```

Utiliser exactement les deux listes de fichiers imprimées par `bind`. Pour `bash start.sh`, fournir aussi les empreintes relues du préfixe dans `PREFIX_A_SHA256` et `PREFIX_B_SHA256`. Avant réactivation, les trois anciennes projections de plan sont remplacées par une attente vide après contrôle de leurs UID, versions et contenus. La chaîne de décision part d’un retrait authentifié. La nouvelle autorisation explicite doit porter une génération supérieure. Seul le contrôleur peut lever ses règles de quarantaine avec ses préconditions natives. L’activation exige le canal appliqué, la condition ATA concordante et la disparition des règles de retrait. Les sondes restent en attente jusqu’à la distribution d’un plan neuf.

La réponse de démarrage est une archive privée à ranger dans `log-start`. Vérifier `status.json` avant tout `bash drive.sh`. Le pilote utilise notamment les trois reçus `hold-trg31-*.json` et le fichier `plan.py` de la version 3.1 épinglée. Les quatre flux cibles et les quatre témoins gardent leurs seuils. Conserver l’archive de pilotage sous `log-drive` et vérifier `driver.json`. Les fichiers de transport de capture et leur assemblage sont produits par `../transport_pending.py`. La comparaison scientifique et la vérification des pertes sont distinctes des contrôles de clôture.

## Clôture et contrôle de la seconde admission

Charger `Close-Pending.ps1` avec la fonction de transport autorisée `Invoke-TrgKubectl`. Le répertoire des preuves est `reassembled/close-c06` ou `reassembled/close-c07`. Les reçus sont créés sans écrasement.

```powershell
. "$Root32/pilot/pending/Close-Pending.ps1"
$cc = @{ Directory=$Directory; Root32=$Root32; ClusterUID=$ClusterUID; CopyA=$CA; CopyB=$CB; Python=$Python }
$snap = Invoke-TrgPendingClose @cc -Stage Snapshot
# Sauvegarder snapshot.tar, le relire sur les deux comptes.
$cc.SnapA = $SA
$cc.SnapB = $SB
$withdrawal = Invoke-TrgPendingClose @cc -Stage Quiesce
```

Si le retrait natif est attesté et son reçu sauvegardé en double, exécuter `Invoke-TrgPendingClose @cc -Stage Access -RetireA $RA -RetireB $RB`. Sinon conserver l’incident et examiner d’abord l’état réel après tout défaut de transport. Lorsque l’échec du retrait natif est établi et les producteurs arrêtés, le superviseur peut demander l’inventaire de métadonnées via `Invoke-TrgPendingClose @cc -Stage Inspect`. Ce contrôle n’ouvre aucun fichier d’épingle. Il exige sur C06 les deux répertoires antérieurs et le marqueur C05 en plus de la nouvelle cible, et sur C07 la seule cible de ce second hôte. Toute divergence bloque la suite. Relire le reçu sur les deux comptes avant `Invoke-TrgPendingClose @cc -Stage Kept -InventoryA $IA -InventoryB $IB`. La clôture de droits avec conservation des épingles ne certifie pas le détachement des programmes.

Le nouveau préfixe ne doit être préparé qu’après le constat de vacance et l’archivage des pièces de la tentative précédente. Un blocage n’autorise ni remise à zéro du journal, ni suppression des archives, ni répétition opportuniste. Les tests hors réseau se lancent avec `python3 -I -B test_pending.py -v`.
