# Adaptive88D — limites de lectures sur deux fenêtres

Cette variante est un contrôle distinct. Elle conserve les six stimuli HG d’origine h05 à h10, quatre artefacts par classe, une seule réconciliation simultanée, un processus opérateur neuf par bras et 72 s observées. Les rangs techniques 38, 40, 39, 41, 43 et 42 déterminent les noms temporaires et leur budget. Vérifier la vacance avant chaque création. Le répertoire privé, l’UID de chaque tentative et le préfixe de dépôt a88/a32d-hNN-AA sont distincts de B. Aucune reprise d’un verdict valide.

## Pourquoi une variante

En mode Native, la file B a une période par cible et un écart global nul. Additionner les fréquences moyennes ne borne pas la somme des arrivées dans toutes les fenêtres. Les démarrages des douze cibles peuvent être proches et la durée de traitement varie. D garde les échéances de cache et la priorité de rattrapage de B. Elle réserve une marge en espaçant légèrement High et Medium. Le seuil τ reste de 6 s à 180 GET/min, 9 s à 120 GET/min. Le calendrier nominal Low reste à τ moins 250 ms.

| Budget | Classe | Période visée en ms | Écart minimum en ms | GET max par cible sur 60 s | GET max par cible sur 72 s |
|---:|---|---:|---:|---:|---:|
| 180 | High | 3 050 | 3 010 | 20 | 24 |
| 180 | Medium | 4 350 | 4 300 | 14 | 17 |
| 180 | Low | 5 750 | 5 560 | 11 | 13 |
| 120 | High | 4 550 | 4 510 | 14 | 16 |
| 120 | Medium | 6 750 | 6 700 | 9 | 11 |
| 120 | Low | 8 750 | 8 600 | 7 | 9 |

Le processus vérifie la portée du plan avant de créer les travailleurs. Chaque cible possède sa propre temporisation monotone. Après retour de Do, y compris en erreur, elle impose l’écart minimum avant l’appel suivant. Un échec HTTP reste visible. Une expiration du contexte annule l’attente. Le transport des lectures signées utilise une connexion neuve pour prévenir un réessai transparent sur connexion réutilisée. Ce changement de transport peut influencer la latence. La source et l’opérateur résident dans le même Pod.

Pour des arrivées réussies espacées d’au moins g, une fenêtre semi-ouverte de largeur W contient au plus ⌈W/g⌉ débuts par cible. À 180, les limites agrégées valent 4 × (20 + 14 + 11) = 180 et 4 × (24 + 17 + 13) = 216. À 120, les limites sont 120 et 144. Les fréquences moyennes visées sur une longue durée sans contention sont 175,60 et 115,73 lectures/min. Ce raisonnement suppose une source répondant normalement, sans duplication de transport ni redémarrage. La limitation est locale à cette exécution de l’opérateur. Un appel défaillant arrivé tardivement, une perte de trace ou une autre instance impose une vérification indépendante. Le seuil de fraîcheur peut encore être dépassé en cas de contention.

## Reproduction

Utiliser la racine 3.1 AKS correspondant à la référence HG, avec les objets Git du parent 19d3b7bb60a951c29bf20e89963715da3588b602 disponibles localement et le cache des dépendances Go 1.27.5. Le lecteur de base provient de la version 956306f. La construction locale refuse les objets manquants et vérifie l’empreinte de l’exécutable. Aucune acquisition dans les tests.

```sh
python3 -I -B build.py "$AKS_ROOT"
python3 -I -B test_capped.py "$AKS_ROOT"
python3 -I -B context.py --aks-root "$AKS_ROOT" --dest "$CONTEXT"
az acr build --registry "$ACR" --image "trg/adaptive88d:$TAG" --build-arg "REGISTRY=$REGISTRY" "$CONTEXT"
python3 -I -B prepare.py --aks-root "$AKS_ROOT" --dest "$DEST" --digest "$IMAGE_DIGEST"
```

Le contexte contient uniquement les sources sélectionnées. Le fichier Dockerfile reconstruit A88 puis A88B, vérifie leurs empreintes, applique les modifications dans la copie et contrôle le binaire D. Utiliser uniquement le digest du manifeste réellement construit, sous la forme sha256 suivie du séparateur et de 64 chiffres hexadécimaux. Le rendu associe cette référence au plan. Vérifier la révision Git de l’exécution et le digest avant déploiement.

Charger le fichier render.ps1 généré dans DEST. Utiliser New-A32DManifest sur chaque bloc avec la même cible isolée et le même fournisseur de stockage privé que B, puis Test-A32DReplicaPair. La version d’origine est 1.0 aux positions 36, 38, 47, 49, 60 et 61. Le rendu garde le même lecteur indépendant HG avec vérification des signatures, des observations et des deux copies. Les noms et contrôles d’identité de la variante sont propres à D. Le script cleanup.py généré vérifie de nouveau les deux copies et les UID. Ne jamais exposer les entrées privées du rendu ni les traces brutes.

```sh
python3 -I -B "$DEST/table.py" "$RESULTS"/h*.json
python3 -I -B "$DEST/compare.py" --aks-root "$AKS_ROOT" "$RESULTS"/h*.json
```

Les pics trace_peak_60s et trace_peak_72s sont calculés sur toute la trace disponible, y compris échauffement et fin, pour chaque largeur semi-ouverte. peak_get_60s et source_get utilisent uniquement les 72 secondes nominales. Les GET source, les requêtes vers Kubernetes, les lectures HTTP 404 du sélecteur d’injection absent et les autres erreurs figurent séparément. Tout dépassement valide reste dans le rapport. Les lignes High portent le coût agrégé une fois par bras. Ne pas additionner ces contrôles au plan historique, ni interpréter une différence avec HG comme un gain à budget effectif égal.
