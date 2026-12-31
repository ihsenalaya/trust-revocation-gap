# C05 après refus du retrait natif

Ce chemin concerne uniquement une tentative C05 capturée et sauvegardée, après mise au repos des charges et départ de l’agent. Il n’exécute aucun retrait natif et ne génère pas de retire.json. Le point d’arrêt `retire.cgroup_not_empty errno=2` correspond à une erreur de lecture dans le contrôle du répertoire encore monté. Il ne prouve ni le maintien de processus, ni l’absence de processus, ni le détachement des liens.

Le lecteur vérifie indépendamment les deux empreintes du fichier capture.tgz, celles du fichier snapshot.tar et les correspondances entre les deux archives. Il réemploie le lecteur de C04 et l’inventaire des objets du pilote. Le Pod créé pour la lecture n’a ni jeton de compte de service, ni capacité Linux supplémentaire. Ses trois montages sont des répertoires existants en lecture seule. La sonde examine uniquement les métadonnées des six entrées attendues dans le répertoire du nouvel UID, le marqueur de porte et les répertoires de niveau supérieur. Elle vérifie la présence du nom du répertoire C04 distinct sans l’ouvrir. Elle ne lit aucun contenu des programmes ou cartes et n’appelle pas BPF.

Les deux observations séparées d’une seconde doivent être identiques. Une différence, une entrée supplémentaire, un UID inattendu ou une preuve de sauvegarde absente interdisent la suite. La présence des six noms ne permet pas de confirmer l’identité des programmes chargés. Leur état d’attachement reste inconnu.

## Utilisation par le superviseur du laboratoire

Utiliser la fonction Invoke-TrgKubectl du contexte privé dédié et les empreintes des relectures des deux comptes. Les variables de la commande suivante portent sur les archives complètes.

```powershell
. "$root32/pilot/direct/inspect05/Inventory-C05.ps1"
$cc = @{ Directory=$dir; ClusterUID=$uids[0]; Root32=$root32; CopyA=$captureA; CopyB=$captureB; SnapA=$tarA; SnapB=$tarB }
$inspection = Invoke-TrgC05Inventory @cc -Stage Inspect
# Conserver et relire le fichier $inspection.File sur les deux comptes.
$retrait = Invoke-TrgC05Inventory @cc -Stage Access -InventoryA $invA -InventoryB $invB
```

Le retrait des permissions exige encore la concordance du journal, des UID, du démarrage du nœud, de la spécification du Pod de maintenance et des observations du Pod de diagnostic. Il retire le Pod d’inventaire et le Pod de maintenance, le webhook, les droits temporaires du périmètre et met son serveur à zéro. Les namespaces, secrets, preuves, répertoires et objets épinglés de C04 et de C05 sont préservés. Sauvegarder aussi access-kept05.txt. Une interruption exige de vérifier les effets réels avant toute reprise. Le test `python3 -I -B test_inventory.py` contrôle les scripts et les refus sur des métadonnées de test, sans exécuter kubectl.
