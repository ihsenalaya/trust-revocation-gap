# Présentation simultanée de deux autorisations encore fraîches

Cette expérience indépendante teste la décision coopérative des pairs TCP. Le journal de laboratoire réside en mémoire dans un troisième Pod. Les trois Pods partagent le nœud d'une exécution. La seconde exécution emploie un autre nœud du même cluster. Chaque délai aller-retour utilise le compteur monotone de son émetteur. Les horloges de nœuds distincts ne sont jamais soustraites.

## Propriété testée

Les clés Ed25519 sont générées en mémoire au démarrage des trois processus. Chaque rôle annonce sa clé publique. Le lanceur relit les UID, adresses et identités de conteneurs et remet une fois au journal la liste complète des pairs admis. Le Pod du journal signe cette liste. Le moteur d'origine `controller/fence32/fence.go`, vérifié octet par octet, scelle et vérifie chaque décision. Le contrôle lie l'identifiant d'évaluation à l'instance du journal et l'identifiant de charge à l'UID du Pod cible. Aucune ressource ATA ni Deployment n'est créée.

1. Le journal publie la génération 1 TRUSTED et les deux pairs l'authentifient. Une requête par sens doit être acceptée. Deux connexions persistantes distinctes servent jusqu'à la fin.
2. Le journal publie la génération 2 REVOKED uniquement après ces échanges. Les deux pairs doivent en attester la lecture et l'installation avant le passage à la génération 3 TRUSTED.
3. Chaque sens présente les deux autorisations 1 et 3 dans **une seule trame** signée, un seul nonce et une seule réponse signée. Les octets de l'autorisation 1 doivent être ceux de sa présentation initiale. La signature, le bail, le lien à l'identité et l'entrée historique authentifiée doivent encore être valides. Une comparaison explicite avec la tête courante vérifiée est seule habilitée à produire `stale_generation` pour 1 et `accepted` pour 3. La vérification de l'entrée historique seule ne donne aucun droit courant.
4. Le lecteur contrôle leur ordre, les deux observations des mêmes octets, les témoins initiaux, le maintien des deux paires de cookies de socket et de ports, l'intégrité de la chaîne et les instants UTC encadrés par le compteur monotone. Le délai de **130 ms strictement** inclut la signature de la demande et la vérification de la réponse par l'émetteur. À l'instant de décision, chaque trame doit encore être valide. Chaque bail dure 12 s depuis son émission avec une réserve exigée strictement supérieure à 5 ms, jusque dans les accusés de fin. La variation de l'intervalle de décalage UTC/monotone sur un même nœud doit rester au plus égale à 5 ms.

Une preuve manquante, une présentation périmée ou une rupture d'identité rendent la démonstration inconclusive. Un verdict signé contraire ou une réponse valide hors délai font échouer un dossier complet. Un arrêt incomplet reste visible dans l'archive, sans déduction de refus de génération. Le contrôle ne mesure ni la disponibilité générale, ni une fréquence de succès, ni le rejet par le noyau. Il n'évalue pas la persistance du journal, le contrôleur Kubernetes ni le chemin eBPF. La coopération de l'application est requise et la source du laboratoire est hébergée par le processus de journal, avec une clé distincte.

## Construction isolée

Dans ce dossier, le répertoire de contexte doit être neuf. La construction copie le fichier de vérification originel, les deux fichiers Go applicatifs et les tests unitaires. Les fixtures de rejeu restent à l'extérieur.

```sh
python3 -I -B context.py "$ctx"
az acr build --registry "$acr" --image trg/d32-livegen:01 --platform linux/amd64 "$ctx"
```

L'empreinte attendue de Dockerfile concaténé au manifeste des entrées est `9a5bf8d8ed68b0d012c684d1ef644a506405dc49662059f80f901e1e8b34ca77`. L'image scratch utilise uniquement le binaire Go statique. La compilation de référence Linux amd64 avec Go 1.27.5, CGO désactivé et `-trimpath`, donne `a702f31bb092bb1397cc3e22313bf8f360e3747b14221936c5f977ac3776b018`. Épingler le digest du manifeste réellement publié, pas un tag. Les tests de messages signés de `python3 -I -B test_replay.py` nécessitent Go et la bibliothèque Python cryptography. Ils n'ouvrent aucune connexion.

## Exécution réservée au laboratoire

Pour chaque exécution, préparer indépendamment les variables d'identité `KUBE_SYSTEM_UID`, `NS_UID`, `JOURNAL_NS_UID`, `NODE_UID` et `BOOT_ID`. Le suffixe u place les pairs dans trg31-hc-u et le journal dans trg31-hc-a. Le suffixe a inverse ces emplacements. Le nom de nœud doit être celui de l'UID et du boot sélectionnés. Utiliser un identifiant neuf à chaque fois et conserver chaque incident, sans remplacement d'une preuve déjà collectée.

```sh
python3 -I -B render.py --node "$node" --run "$run" --registry "$registry" --digest "$digest" --out pilot.json
bash run.sh pilot.json dry
bash run.sh pilot.json execute
```

Utiliser par exemple `trg32-livegen-u-01` et `trg32-livegen-a-01`. Interdire toute concurrence sur un même identifiant. Le lanceur autorisé doit pouvoir lire les namespaces et le nœud, créer et lire les trois Pods, suivre leurs phases, lire leurs journaux et exécuter la seule commande `/livegen admit` dans le journal. Le rôle workload des Pods ne reçoit aucun jeton ni aucun droit nouveau. Les flux autorisés sont l'IPv4 TCP du journal vers les deux pairs sur 8081 et entre eux sur 8080. Ne modifier aucune NetworkPolicy pour forcer le résultat. Le journal écrit uniquement le fichier de démarrage non secret en mémoire sur son volume éphémère. Le nom du cluster, les clés publiques et les adresses des Pods restent dans l'archive privée.

## Rejeu et clôture

La sortie d'exécution est un tar privé encodé en base64, sous le répertoire du run. Préserver aussi la sortie des erreurs. Après archivage et relecture indépendantes des deux copies, calculer pour chacune l'empreinte du fichier SHA256SUMS. Les lecteurs emploient ces empreintes d'entrée, pas une empreinte extraite d'un résumé. Le contrôle réuni impose un même cluster et des nœuds et boots distincts.

```sh
python3 -I -B replay.py "$dir" --manifest-sha "$pin" --digest "$digest"
python3 -I -B both.py --digest "$digest" --archive "$dirU" "$pinU" --archive "$dirA" "$pinA"
```

Codes de sortie 0 pour PASS, 2 pour FAIL et 3 pour INCONCLUSIVE. Une ligne d'observation représente un aller-retour par sens et génération active. La couverture finale comporte quatre présentations doubles sur deux nœuds et quatre témoins initiaux distincts.

Pour retirer uniquement les Pods terminés d'un run déjà sauvegardé, replacer les deux empreintes relues dans `COPY_A_SHA256` et `COPY_B_SHA256`, conserver les cinq variables de portée initiales, puis appeler `bash cleanup.sh "$run"` depuis le parent du répertoire extrait. Le script revalide les objets nommés, leurs UID, leur propriété et l'image attendue. Une requête de retrait contient les préconditions UID et resourceVersion relues. Aucune suppression par sélecteur ou par nom seul n'est autorisée.
