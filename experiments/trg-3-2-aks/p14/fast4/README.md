# Fast04, observation des générations au premier retrait

Ce contrôle indépendant porte sur `p4-b01-default`. Il ne remplace ni [Fast03](../../results/restart/README.md) ni une unité principale. L'essai part d'une nouvelle décision et d'un nouveau journal. Le champ `retry_of` est absent au lancement. Le contexte et le digest de l'opérateur doivent correspondre à cette variante.

La première barrière de Fast03 a lu une consigne à zéro réplique, deux Pods encore actifs et des générations 3 demandées contre 2 observées pour le Deployment et le ReplicaSet. La vérification a donc refusé d'attester l'application. Les lectures ne donnent ni l'instant précis d'application par Kubernetes ni la cause d'une éventuelle lenteur du serveur.

## Différence expérimentale

Après la réponse du PATCH de réduction, le premier processus vérifie la portée signée et les deux UID certifiés avant l'action. Le seul ajout au chemin du contrôleur consiste à observer la convergence du Deployment et du ReplicaSet avant la barrière déjà utilisée. Cette observation est activée exclusivement pour B, sur la première décision REVOKED consécutive à la dernière autorisation appliquée et liée au même artefact. Aucun changement de la durée de grâce, des sondes, du rythme de reprise, du contrôle du journal ni des exigences API, CRI et Linux.

Au plus trois relevés sont autorisés. Le premier est immédiat, les suivants après une attente de 250 ms. Le contexte d'observation expire après une seconde. L'UID, le modèle et le sélecteur doivent être les mêmes. Une erreur de lecture ou un remplacement interrompt le chemin de succès. Le contrôleur ne réessaie aucune écriture à partir d'une donnée partielle. Dès que la génération est observée, ou à la dernière lecture disponible, le contrôleur revalide le journal puis exécute la barrière native `afterScale31`. Une éventuelle éviction reste conditionnée par cette barrière et ses préconditions UID et version. L'état pending exige toujours des preuves positives de terminaison. Le processus relancé n'emprunte pas ce nouveau chemin.

Le premier relevé ajoute trois listes, chaque relevé suivant un GET et trois listes. Une relecture du journal clôt l'observation. Ces appels ont leur propre coût et peuvent influer sur le délai. Les messages `trg32_convergence` et les lectures API sont conservés dans le journal privé et dans `scale_samples32`. L'unique barrière native initiale et les observations ultérieures restent séparées. Le lecteur recoupe chaque relevé avec le journal signé, le transport, les UID initiaux et les horloges. Toute preuve contradictoire empêche un verdict favorable pour le drainage.

## Reproduction

Le contexte `30b1d7e8a3b9c825751ff354193bae1221029571e077c3ebd1513f0d54a8944f` dérive de Fast02. Construire le contexte dans un dossier neuf. Le Dockerfile utilise l'argument de construction REGISTRY et l'image publiée dans le dépôt privé `trg/p1432fast`. Le rendu prend le même modèle de collecteur privé sur l'entrée standard que Fast02. Le build dd3j est épinglé par son manifeste `97ae18650cf2e5549b820b35213ff06d3e2f543b633454c735705c91559f3204` et le SHA-256 de l'opérateur `f18c5408f263c564a9fc6f849c0daceda31b38dd0f88e47bf6a53054ad688bcd`.

```sh
python3 -I -B context_fast4.py --aks-root "$AKS" --dest "$CONTEXT"
python3 -I -B test_build.py --aks-root "$AKS" "$OPERATOR"
python3 -I -B test_fast4.py --aks-root "$AKS"
python3 -I -B fast4.py --aks-root "$AKS" --image-sha "$IMAGE_SHA" --operator-sha "$BINARY_SHA" \
  --cluster-uid "$CLUSTER_UID" --namespace-uid "$NS_UID" --nodes "$N0" "$N1" \
  --unit p4-b01-default --attempt v32fast04 --registry "$REGISTRY" < "$TEMPLATE" > "$PRIVATE_RENDER"
```

Le raccourci local suivant utilise les paramètres du manifeste antérieur. Il refuse toute différence de portée, vérifie le rendu de Fast03, crée le fichier seulement s'il est absent et contrôle les 16 objets. Les UID et les nœuds doivent encore être confrontés à la cible active. Les copies proviennent des deux relectures indépendantes. Les fichiers d'entrée, les sorties et le ticket de nettoyage restent privés.

```powershell
$arguments = @('--aks-root',$aks,'--prior',$fast03,'--template',$template,'--manifest',$fast04)
python -B ./local.py render @arguments
python -B ./local.py check @arguments
python -B ./local.py review @arguments --copies $copyA $copyB
```

Utiliser le lecteur privé de Fast02 avec le module `fast4`, puis `fast4.profile().project(fast4, args, result)` après `result = fast4.verify(*args)`. Seules deux copies relues et concordantes permettent la clôture. Les tests isolés ne fournissent aucune mesure de délai. Une transition vérifiée pending vers applied ne constitue pas un canal invariant au sens du contrôle strict de redémarrage. Ces deux verdicts restent distincts.
