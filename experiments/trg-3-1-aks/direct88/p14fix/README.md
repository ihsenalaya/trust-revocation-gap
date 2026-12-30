# Contre-épreuve P1/P4 sur AKS, réduction à zéro puis éviction

La série `direct-p14-rs-observed-1` est indépendante du plan de 88. Ses observations sont rattachées au SHA-256 des fichiers bruts d’origine. Elles ne remplacent aucun résultat de [P1/P4](../p14.csv) et ne comptent pas dans sa couverture.

## Hypothèse et réfutation

Dans les [trois contre-exemples initiaux](../p14/chronologie.json), deux évictions ont reçu un code 201 après la réponse 200 du PATCH du Deployment. Chaque essai a montré un nouvel UID sous Linux. Pour B01 default, le remplaçant a le même ReplicaSet que les deux répliques initiales. L'API échantillonnée n'établit pas cette parenté pour les deux suivis longs.

Le contrôleur B d’origine relit le Deployment puis utilise la liste des Pods antérieure au PATCH. La réponse du Deployment ne date pas la prise en compte du changement par le ReplicaSet. Une éviction reçue alors que le ReplicaSet cherche encore à maintenir deux répliques pourrait déclencher un remplacement. Une création engagée avant le PATCH, une autre origine ou un conflit restent possibles. La génération du ReplicaSet au moment des anciennes évictions n'a pas été mesurée.

[Le changement d'ordre](order.patch) conserve la décision, la politique réseau, la réduction à zéro et les durées de grâce. En B seulement, les Pods sont relus avec les validations d’appartenance existantes. [Le contrôleur](barrier.go) vérifie que le Deployment et ses ReplicaSets ont observé la génération désirée et que le nombre de répliques demandé est nul. Tant que cette condition manque, il renvoie une erreur visible à la boucle de réconciliation existante. Celle-ci conserve le refus et réessaie même sans changement de décision. Le contrôleur ne bloque pas en attendant la disparition de tous les Pods. Il émet encore les évictions nécessaires pour les Pods résiduels qui ne sont pas déjà en terminaison. Le changement de séquence ne constitue pas une transaction Kubernetes.

## Mesure et sélection

Une seule contre-épreuve par observation défavorable avec remplacement vérifié. Au démarrage, p1-long-01, p1-long-02 et p4-b01-default sont éligibles. La même règle s’applique aux nouveaux cas. Une invalidité technique conserve son propre reçu et une reprise liée par `--retry-of`. Ne pas reprendre un résultat scientifique valide. La sélection sur l’échec initial exclut toute estimation non biaisée de l’efficacité moyenne. Une série sans remplacement observé ne suffit pas à démontrer sa suppression systématique.

Le [rendu](render.py) conserve les deux lecteurs sur la même image, la source signée, les profils, les placements, les horloges et le suivi de [l’original](../LECTURE.md). Le collecteur emploie la nouvelle image, conserve les événements du contrôleur et écrit sous `p14fix/<tentative>/`. Chaque tentative a son propre sous-dossier du volume. Les conditions réseau, l’image applicative, les identités de service et les droits restent identiques. Les lectures supplémentaires des ReplicaSets et le délai de reprise font partie du changement testé. Les cinq séries API, CRI × 2 et Linux × 2 restent indépendantes du journal de la correction.

Le verdict `status` reprend le calcul initial. Le critère additionnel `replacement_test` classe comme FAIL toute nouvelle identité observée par l’API, même avant Running, un nouveau processus de conteneur lié à un autre UID, un changement de CID sous le même UID ou un échec du critère initial. PASS exige une observation stricte complète, un statut initial favorable et la confirmation finale du contrôleur. Toute autre mesure recevable est INCONCLUSIVE. Les lectures irrégulières et les censures sont conservées. Aucune présence Linux ne suffit à démontrer la capacité à rendre un service. Une création et une sortie entièrement entre deux relevés peuvent échapper à la mesure.

Les champs `*_confirm_ns` bornent les premières confirmations après publication. `scale_ack_after_decision_ns` va du marqueur de décision aux en-têtes de réponse du PATCH. Les champs `*_after_scale_ns` partent de ces en-têtes. Les instantanés `rs_nonzero_samples`, `deploy_lag_samples` et `rs_generation_lag_samples` peuvent se recouvrir. Ce sont des comptes de lectures, sans interprétation en durées ni en répétitions indépendantes. La première lecture prête n’est pas l’instant exact de convergence. Une cellule vide signale une valeur indisponible.

## Reproduction et contrôle

Depuis le répertoire AKS, la construction utilise le même contexte que HC, avec le sous-répertoire de cette variante et le manifeste de multitrust. Le SHA-256 du binaire est imprimé par la construction. Employer les empreintes vérifiées du registre et du binaire.

```sh
az acr build --registry "$ACR" --build-arg "REGISTRY=$REGISTRY" --image "trg/p14fix:$TAG" --file direct88/p14fix/Dockerfile .
cd direct88/p14fix
python3 -I -B test_fix.py -v
python3 -I -B project.py
python3 -I -B render.py run --unit "$UNIT" --attempt "$ATTEMPT" --baseline "$BASELINE" \
  --registry "$REGISTRY" --nodes "$N0" "$N1" --image-sha "$P14FIX_IMAGE_SHA" \
  --operator-sha "$P14FIX_OPERATOR_SHA" < "$PRIVATE_TEMPLATE" > "$PRIVATE_LIST"
```

Le modèle privé est un Pod collecteur réussi, les identifiants de tentative corrigée commencent par `fx`. La liste rendue reste privée. Lancer dans les deux namespaces réservés uniquement après vacance et validation de la cible. Les empreintes de l’image et de l’opérateur sont fournies à la vérification hors des preuves de la tentative.

Dans un processus Python distinct, appeler `audit.compare(avant1, avant2, apres1, apres2, unite, tentative_originale, tentative_extra, sha_operateur, sha_image)` sur les copies privées. Chaque copie est un dictionnaire reliant `opening.json`, `raw.json.gz` et `result.json` à leurs octets bruts. Le rejeu contrôle les signatures, les programmes, les deux copies et les cinq flux, puis compare les UID, CID, PID 1, ticks de départ et cgroups. La commande `python3 -I -B project.py --append-verified` accepte sur l’entrée standard un tableau JSON des retours vérifiés. Elle écrit exclusivement `resultats.csv`. Le nettoyage utilise le reçu de `audit.receipt` et [le même script ciblé](../p14/cleanup.py) après contrôle des deux copies. Les fichiers de preuve privés restent conservés.

