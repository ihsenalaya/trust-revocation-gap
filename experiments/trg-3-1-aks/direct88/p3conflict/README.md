# P3Conflict — contrôle supplémentaire 80/2

Une seule vague reprend la charge de `p3-01-80-2` et les critères de P3Fix dd2f.
Elle ne contribue à aucune des 88 positions. La première vague n’est ni relue
ni exécutée. Le lecteur embarqué exige les deux copies complètes scellées de
`d88p3fix/r02/`, leur rejeu indépendant, le nettoyage et 80 baux valides au
départ. SHA-256 du résultat d’origine
`a0c3960069d3d7b824d6d9388dc25d7d0b5055b21c6ab8876681b998a55151a6`.

## Construction et rendu

Depuis `experiments/trg-3-1-aks`, le responsable de l’acquisition peut lancer
la construction dans ACR. L’image de base de mesure et les sources sont figées
dans le Dockerfile. Le build dd2k verrouille `$Digest='sha256:c8427ab7cedfd1268f70d0dd4431ec46a408ee5c2d361a3f9836730c2cc0e70d'`
et l’opérateur `0e92a6e9d0a3c1b49d2a1b4edbcb5feb5b443c4a55cd0f2d0d57ba2f62998979`. Le test d’inventaire et les régressions Go et Python de
l’image doivent réussir avant le rendu.

```powershell
az acr build --registry $Acr --platform linux/amd64 --file direct88/p3conflict/Dockerfile --build-arg "REGISTRY=$Registry" --image "trg/d88-p3conflict:$Tag" .
. ./direct88/p3conflict/render.ps1
$previous='a0c3960069d3d7b824d6d9388dc25d7d0b5055b21c6ab8876681b998a55151a6'
$manifest=New-D88P3Conflict -First 2 -Last 2 -Previous $previous -PilotDigest $Digest -Registry $Registry -Revision $Revision -Parameters $Parameters -TenantId $TenantId -Nodes $Nodes -Until $Until
```

Conserver ce manifeste en privé. La fonction renvoie les quatre objets de
P3Fix avec les noms du contrôle. Le seul droit de lecture supplémentaire est
`get pods` dans `trg31-hc-a`. Aucun droit de suppression de Pod ou de ReplicaSet
n’est ajouté. Le collecteur de `trg-q1` utilise le sous-chemin PVC
`d88p3conflict-02-02-only`. Les déploiements, ATA et canaux portent
`pc-02-00` à `pc-02-79`. Les écritures sous `d88p3conflict/r02/` sont exclusives.
Le paramétrage hérité d’une tentative technique distincte requiert
le SHA de l’incident précédent, une absence de début de mesure et le nettoyage.
Une mesure commencée, défavorable ou censurée ferme cette voie.

## Effet et limites

Deux workers, 80 digests, période de 3 s, débit Kubernetes 40 QPS et rafale 60
restent inchangés. La préparation des baux précède la libération de la vague.
Chaque demande d’éviction cible l’UID et la resourceVersion. Un 409 déclenche
au plus trois relectures nominatives directes par réconciliation et UID.
Les deuxième et troisième vérifications attendent respectivement 80 et 120 ms.
L’ATA, sa décision révoquée, les deux canaux, le Deployment à zéro marqué
et la chaîne des propriétaires sont relus. Les listes de ReplicaSets et de Pods
doivent être complètes. Tout changement d’UID, remplacement ou changement de
révocation interdit de reprendre l’ancienne demande sur cet autre objet.
Une seule nouvelle demande au plus est admise après 409 sur le même Pod encore
actif avec sa nouvelle version corroborée. Chaque opération et son issue sont
journalisées. Les cycles ultérieurs du contrôleur restent observables séparément.

Un 404 du sous-chemin d’éviction exige un GET nominatif renvoyant le statut
Kubernetes NotFound du Pod exact. Après conflit, il faut en outre établir la
filiation, observer les générations du Deployment et des ReplicaSets à zéro
et la liste vide. Les observations séquentielles ne constituent pas une
transaction atomique. Un 409 seul, une demande simplement acceptée ou un
autre nom introuvable ne clôturent jamais un conflit. L’absence via l’API
ne prouve pas l’arrêt des processus Linux. Une recréation très courte entre
deux lectures reste possible.

## Rejeu hors ligne

Conserver le chemin relatif du lecteur `../p3fix/audit.py` dont l’empreinte est
contrôlée. Chaque racine désigne une copie physique distincte, au-dessus du
préfixe du contrôle. Le paramètre final épingle le résultat de **cette**
acquisition. Ajouter `--backup` pour contrôler uniquement la sauvegarde, y
compris en cas d’incident. Les fonctions Python `audit(read,2,1,expected)`,
`validate_backup` et `verify` ont les mêmes signatures que pour P3Fix.

```sh
python3 -I -B direct88/p3conflict/test_conflict.py
python3 -I -B direct88/p3conflict/audit.py "$LEFT" "$RIGHT" 2 --expected "$SHA_RESULT"
```

Les métriques historiques de convergence à 5, 10, 30 et 60 s,
le suivi de stabilité et le nombre de canaux appliqués sont calculés avant
les contrôles supplémentaires. Les compteurs `eviction_http`, `direct_404`,
`post_retries` et `resolved_conflict_calls` portent sur des opérations.
`conflicting_targets`, `conflict_unresolved_targets` et
`applied_at_end_with_unresolved` portent sur des cibles distinctes. Une
même cible peut subir un conflit laissé sans solution puis afficher un canal
appliqué à la fin. La table `final_channel_by_initial_request` croise les
premières demandes de chaque réconciliation et UID avec la photographie finale.
Les relectures de listes simultanées sont rapprochées une seule fois par
intervalle monotone et chemin. Le transport ne fournit pas de deuxième copie
des corps de réponse. Le rejeu croise les valeurs projetées par le client,
les UID du suivi indépendant et les requêtes observées. Les résultats restent
exploratoires. Une seule vague ne mesure ni un effet causal ni une fréquence
de défaillance en production.
