# Première éviction et redémarrage avec la même identité

## Périmètre

Le contrôle `v32fast02` reprend le profil `p4-b01-default` hors série. Il reste indépendant des 88, de la mesure initiale et des contrôles `v32fresh01` et `v32fast01`. Le nouveau binaire doit être vérifié contre l'empreinte ACR de la variante. Les données précédentes restent interprétées exclusivement par leurs propres lecteurs.

Le lecteur 3.2 historique exige un canal invariant avec une action déjà appliquée. En cours de terminaison, ce critère reste inconclusif. Le test supplémentaire de terminaison suit séparément la transition `pending` puis `applied`. Un retour favorable de la confiance ou l'apparition d'une nouvelle instance conserve sa portée d'échec. Les garanties de signature, de fraîcheur du défi au premier cycle de reprise, de contrôle de périmètre et de traitement des incidents restent actives.

## Modification

Dans la première variante l'opérateur démarrait avant les Pods. Il ne recevait la liste d'identités initiales qu'au redémarrage. Cette liste absente empêchait de reconnaître lors de la première éviction les deux Pods initiaux pourtant déjà en terminaison.

Le premier processus retient désormais en mémoire les cinq UID de la dernière autorisation appliquée. Il s'appuie sur les mêmes lectures Kubernetes que le contrôle d'identité existant. Le calcul est réservé à deux Pods vivants, prêts, sans redémarrage ni finaliseur et rattachés au même ReplicaSet. La liaison avec le retrait suivant exige une génération consécutive, un engagement distinct dans le journal, le même sujet et une version de preuve plus récente. Ces identités ne déclenchent aucune autorisation. Le processus relancé reçoit toujours son relevé indépendant de la ligne de base.

Seule une barrière positive et complète sur le Deployment et les ReplicaSets, suivie de la vérification des Pods initiaux en terminaison, permet de déclarer `pending`. La grâce de 30 secondes est conservée. Le code confirme la même révision du canal à la reprise puis une unique écriture `applied` après revalidation. Le collecteur ajoute une lecture ciblée de l'ATA avant l'arrêt initial pour distinguer l'absence de confirmation d'un échec déjà publié. Le lecteur rapproche les UID, les révisions, la chaîne de filiation, l'action `evict`, le journal et les preuves de terminaison.

Les deux GET indépendants de l'ATA et du Deployment sont lancés concurremment uniquement dans le processus redémarré de cette variante. Leurs erreurs remontent avant la lecture des canaux et toute action. Le nombre de requêtes ne change pas pour ces paires. Le journal, la comparaison des identités, le garde de changement de génération, les GET de politique et le contrôle ReplicaSet puis Pods gardent leurs points de validation. Un seul travail de réconciliation est actif. Les lectures ciblées à 250 ms restent bornées comme dans la première variante. L'observateur ne réveille pas le contrôleur.

## Lecture des délais

Les [intervalles des deux contrôles précédents](../../results/drain/comparison.json) donnent 80–350 ms puis 342–631 ms entre l'absence observée dans l'API et le dernier PUT. Ils se recouvrent légèrement. Les nœuds ont changé entre les acquisitions et ces bornes ne constituent pas des intervalles de confiance. La diminution du nombre d'écritures de 22 à 2 n'a donc pas démontré un gain de temps. La disparition des objets, la sortie du processus Linux, l'arrêt selon CRI, l'état du canal et l'accusé de réception de l'ATA restent mesurés séparément.

Dans le nouveau contrôle, `applied_minus_api_empty_ns` compare l'observation indépendante de liste vide à l'écriture du canal. `empty_hint_ns` borne la lecture de liste vide par le contrôleur lorsqu'elle a effectivement eu lieu, et `hint_to_applied_ns` borne la suite de la réconciliation. Ces deux champs restent nuls en l'absence d'indication observée. La durée du PUT terminal et le nombre de paires de GET dont les intervalles se recouvrent sont publiés à part. Les horloges encadrent les opérations. Elles ne datent pas individuellement le traitement par le serveur API.

## Vérification

Depuis ce dossier, définir AKS sur la racine en lecture seule de la livraison 3.1 dans experiments/trg-3-1-aks. Le paramètre OPERATOR pointe vers le module Go correspondant aux empreintes du parent et le chemin CONTEXT vers un dossier neuf.

```sh
python3 -I -B test_build.py --aks-root "$AKS" "$OPERATOR"
python3 -I -B test_fast2.py --aks-root "$AKS"
python3 -I -B context_fast2.py --aks-root "$AKS" --dest "$CONTEXT"
```

L'assemblage doit produire `710f8ca96353ead0f309a60048fe719bbeec982b7ff580f0260905765fcee0cc`. Le Dockerfile généré prend le seul argument de construction REGISTRY. Les paramètres du rendu et les fonctions Python `verify`, `receipt` et `cleanup` suivent exactement l'interface de la variante fast. Utiliser uniquement `--attempt v32fast02`, sans prédécesseur. Le nettoyage reste conditionné à la vérification des deux copies et des UID, avec conservation du journal.

Le contexte est celui du build dd39 avec le manifeste OCI `sha256:47fd76889c53af0c627746a6739f7653292c3a01791940c6d23c0f2ec21b419c` et le SHA-256 du binaire `6cc73452b702be781b7c0b899df0f67ca08ec8bc6762961e7291df7889b7000a`.

Le lecteur privé peut invoquer `profile2.project(audit32, args, r)` après `r = audit32.verify(*args)`. L'appel relit les deux empreintes et le verdict, imprime la projection et renvoie le dictionnaire. Le lancement local `python3 -I -B profile2.py projection.json` rapproche ensuite cette projection des données de référence de results/drain/comparison.json. Pour chaque métrique, la différence de bornes désigne l'intervalle de la nouvelle observation moins l'ancienne. Un recouvrement ne démontre ni égalité ni supériorité. La procédure refuse les comparaisons si la nouvelle terminaison n'est pas entièrement confirmée.
