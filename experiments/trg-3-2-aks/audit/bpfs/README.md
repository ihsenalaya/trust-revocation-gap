# Présence des chemins TRG après arrêt et redémarrage

Ce contrôle ponctuel compare les identités avant et après le cycle du cluster. Il s’exécute pendant une période de vacance de `trg31-system`. Les pilotes C03 à C20 utilisent les racines C02, C09 et C14 à C20. Le périmètre comprend les 22 chemins nommés `/sys/fs/bpf/trg32-pilot-c-NN` pour NN de 01 à 22.

## Observations admises

- Deux observations identiques à une seconde d’intervalle par nœud. Une absence exige ENOENT lors du contrôle de la composante nommée. Toute erreur d’accès ou différence entre les observations empêche la conclusion.
- Les UID des namespaces et l’inventaire courant des deux nœuds sont vérifiés. `boot_changed` exige que le démarrage observé diffère des deux démarrages antérieurs. `same_node_uid` et `same_node_name` précisent séparément la continuité d’identité Kubernetes. Une machine de remplacement ne peut attester directement l’état de celle qu’elle remplace.
- Le lecteur accède au montage parent de bpffs en lecture seule récursive, sans création de répertoire. Il vérifie le système de fichiers et le démarrage dans le Pod puis interroge uniquement les métadonnées des noms TRG par descripteur de répertoire. Il ne suit aucun lien, n’énumère aucun répertoire et ne lit aucune carte, aucun programme ou lien eBPF. Aucun privilège BPF, accès au réseau hôte, PID hôte, jeton Kubernetes ni capacité Linux. La suppression de chaque Pod utilise les préconditions UID et version de ressource.
- Si les deux démarrages ont changé et tous les noms sont absents, le résultat documente l’absence des chemins TRG sur les noyaux actuels. Il ne date pas le détachement des programmes de l’ancien noyau. Il ne certifie pas le détachement par le retrait natif avant l’arrêt, ni l’absence d’autres objets sans épingle. Les [réserves de C19 et C20](../../pilot/recover19/audit/RETRAIT.md) restent valides.
- Aucun effacement de fichier ou d’objet BPF. La présence d’un chemin déclenche un examen distinct. Son nom seul ne donne pas l’autorisation d’y toucher.

## Exécution

Depuis le répertoire 3.2, dans le contexte privé du laboratoire disposant de la fonction existante `Invoke-TrgKubectl`. Utiliser un identifiant inédit à chaque lecture. L’accès nécessite get sur les nœuds et namespaces concernés, list sur les nœuds, accès aux seuls Pods de contrôle et à leurs journaux dans `trg31-system`. Deux lectures du statut et un contrôle de vacance sont effectués autour des observations.

```powershell
. "$root32/audit/bpfs/Read.ps1"
Invoke-TrgBpfs -Directory $work -Root32 $root32 -NodesFile "$work/node-inventory-round4.private" -ClusterUID $uids[0] -Registry $reg -Id r01
```

Le répertoire privé conserve les paramètres, les identités et le reçu. Les tests hors cluster `python3 -I -B audit/bpfs/test_read.py` vérifient le traitement des noms, des erreurs et de la présence d’un chemin. Aucune mesure AKS ne provient de ces tests.
