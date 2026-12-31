# C10 — refus du retrait natif des épingles

**Le retrait de C10 reste non certifié.** La tentative a atteint le contrôle du répertoire cgroup pendant que le Pod de maintenance était encore disponible. La fermeture plus précoce des producteurs ou une attente plus longue ne résout pas la condition observée. Pour C11 et C12, conserver la séquence native et arrêter le retrait au premier refus.

## Preuves expurgées

L'examen est hors ligne. Les empreintes identifient les octets examinés sans publier de noms d'hôtes, d'UID, d'adresses, de jetons ou de journaux privés. Seule la [référence publique du témoin A](../renewal120/published/A/overview.csv) contient l'empreinte de la capture. Les autres pièces sont réservées au détenteur des archives. Aucune nouvelle lecture des espaces distants n'est revendiquée.

| Pièce | SHA-256 |
|---|---|
| Capture C10, conforme à la référence A | `d33b557566ee8787cfdf8ce2b1337bce9cf5c07c82784eff59b2ba73ae8beb3c` |
| Instantané avant fermeture | `56953726812285ed61af4ff3bf5edf97ec2392385773cefc3a7c050ea3085ad9` |
| Manifeste interne de l'instantané, vérifié contre les entrées de fermeture | `7158a2dfd4e49aaecc159f8b65ffe73daa0c1d8be64057709a12f1d797f501ba` |
| Script de fermeture rendu pour C10 | `1117856b4bd0a9eda5eb3b5217491a2bde2dd21d54adb6bcd73784a440f77499` |
| Script de retrait, identique à [retire.sh](../retire.sh) | `ce4f0c3ac10339ff0731a22e21c95df48e76b2d9c0b5397dea753b7710e070df` |
| Réponse privée à la mise au repos | `0b604d07703d63038b53d0b1442cf338f687a1eb8c716fddbe22992716e6a2e3` |
| Inventaire C10 après le refus | `40cb390488bab9d4ed2527af0bcb09d514fc197fbc227e4884a0cdab7c9397bf` |

La réponse rapporte successivement `stage=retire.cgroup_not_empty errno=2` et `stage=entry.mode errno=2`, puis une sortie 1. Le second diagnostic propage le premier. Un reçu favorable `retire_exit=0` manque.

L'instantané rattache le Pod de maintenance au reçu de création et à la cible. Son conteneur est en cours d'exécution avec zéro redémarrage. L'[inventaire de repli](../renewal120/withdraw.py) rattache le même UID de maintenance et la même cible à la capture et au manifeste. Il constate encore `Running` après le refus. Ces observations encadrent l'incident et écartent l'expiration du maintien de quinze minutes comme cause de cette erreur. Les deux passages d'inventaire concordent pour les six entrées de la cible. Le contenu des programmes n'a pas été vérifié, la disparition du cgroup et le détachement des liens restent inconnus. Le retrait des épingles n'est pas constaté.

## Ordre et point d'arrêt

1. Dans le [chemin de fermeture](../direct/close.sh) rendu pour C10, lignes 122 à 132, la cible passe à zéro et l'absence de Pods protégés est vérifiée. Le client, le témoin, l'observateur, le contrôleur et la source sont ensuite arrêtés. Le retrait attend la disparition de l'agent.
2. [retire.sh](../retire.sh) contrôle les identités de la campagne, du démarrage, du journal et du workload, la vacance, l'absence d'agent et le Pod de maintenance en cours d'exécution. La commande native utilise le montage d'origine de la cible.
3. Dans [le générateur du contrôle natif](../direct/progfix.py), le nom `retire.cgroup_not_empty` est affecté **avant** `cg.ReadDir(-1)`. Atteindre cette étape implique que l'ouverture du répertoire et `Fstat` ont réussi et que l'inode et le nombre de liens sont non nuls. Le nombre exact de liens n'est pas établi. Le retour ENOENT lors de cette lecture ne prouve ni une liste vide, ni une liste effectivement non vide. Le code n'a pas atteint la vérification de `cgroup.events`, du bail, du détachement, des identités des programmes et cartes ni l'effacement.

## Conséquence pour C11 et C12

Un appel avant disparition de la cible ou de l'agent contredirait les gardes de vacance. Un cgroup actif avec fichiers visibles ne satisfait pas le contrôle natif. Après disparition du Pod, l'API Kubernetes ne date pas la destruction du cgroup et ne garantit aucune période pendant laquelle le montage d'origine renverrait simultanément une liste vide lisible, une absence vérifiable de `cgroup.events` et deux liens détachés. Réordonner la fermeture des autres services modifierait le moment de la lecture sans établir ces conditions.

Il n'existe donc **aucune correction d'ordre démontrée** pour cette chaîne. Conserver les preuves, la distinction entre retrait des permissions et retrait des objets noyau, ainsi que l'inventaire de repli si le retrait natif échoue. Le [diagnostic de lecture](review.py) s'interdit tout effacement, même si les contrôles complémentaires sont favorables. Ces constatations ne préjugent pas du résultat d'un retrait natif sur une nouvelle tentative.
