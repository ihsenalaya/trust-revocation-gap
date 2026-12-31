# C12, interruption avant distribution du plan

Cette procédure spéciale est réservée à l’échec du deuxième nœud. Les trois ConfigMaps de plan, le journal et l’ancre conservent leurs identités. L’origine est une discordance entre le SHA du module de plan fourni par le superviseur et celui du module dédié aux noms du nœud B. La première commande s'est arrêtée à `prepare` avec le code 1. Le plan du répertoire d'origine est vide. Lors du second passage, les sondes avaient redémarré dans les Pods d'origine et le contrôle `peers` a quitté au code 4. Aucun plan n'a été diffusé. Ces données ne comptent ni comme mesure de trafic ni comme essai réussi.

Les anciennes sorties, les deux traces de commande et les scripts de l'essai sont conservés sans correction rétrospective. La preuve du dernier retrait est distincte du relevé de trafic absent. L’exécution de retrait se limite à l’autorité, aux UID du journal de B et aux droits déjà ouverts. Il ne faut pas répéter le retrait une fois signé.

## Portée

1. `abort12.sh` exige les identités du cluster, de l’hôte, du Pod cible et du signataire, le journal TRUSTED de B et les trois projections non modifiées. Il demande le retrait explicite avec le signataire existant, puis attend sa publication appliquée.
2. `abort_capture.sh` vérifie le retrait, relit les trois projections, les états des Pods, le précédent journal des quatre sondes, les politiques et les reçus de l’agent. La capture segmentée utilise l’index privé de la tentative C12. Aucun relevé manquant n’est reconstruit.
3. `abort_close.py` accepte seulement les statuts des deux échecs et les entrées de ce périmètre. Il vérifie la chaîne de générations signées de 65 à 192, l'identité des deux règles, la liaison au Pod, la chaîne signée de l'agent et le dernier état REVOKED. Il ne produit aucun verdict de trafic.
4. `CloseAbort.ps1` exécute les étapes de fermeture du pilote sur cette acquisition interrompue. Le contrôle de retrait vérifie sur le snapshot la fin du dernier conteneur de sonde en code 3, le compteur de redémarrages et l'UID du Pod inchangé. Le conteneur init doit avoir réussi sans redémarrage. Le retrait des objets noyau reste réservé à la voie native. Un inventaire sans détachement certifié reste explicitement marqué comme tel.

## Vérification hors ligne et fermeture bornée

```powershell
# Après récupération unique des fragments et dans la racine du dossier live120
python -E -P -B abort_close.py assemble $c12
# Conserver et relire deux fois la capture sur les deux comptes indépendants.
. ./CloseAbort.ps1
$x=@{Directory=$c12;ClusterUID=$clusterUid;Root32=$root32;CopyA=$ha12;CopyB=$hb12}
Invoke-TrgAbortClose @x -Stage Snapshot
# Après vérification des deux copies du snapshot
$x.SnapA=$sa12
$x.SnapB=$sb12
Invoke-TrgAbortClose @x -Stage Quiesce
```

Si le retrait est certifié, utiliser `Access` avec les deux reçus du retrait. En cas de refus natif après extinction vérifiée des Pods, conserver l’erreur, puis choisir `Inspect` et `Kept` après relecture de l'inventaire sur les deux comptes. Appliquer la restauration des six modèles techniques selon le guide de `live120`. La reprise TCP requiert une nouvelle tentative, de nouveaux UID de Pods et le plan propre au nœud B. Le journal de retrait et son préfixe doivent être préservés.

La copie publiée de `abort_capture.sh` omet l’espace final de la ligne 75. Empreinte de la commande de capture initiale avant ce nettoyage typographique `cdf1ef0bc39fabb7d6c07a748ec02c0e5039cfaa02a4bd70d732a424838eca68`.
