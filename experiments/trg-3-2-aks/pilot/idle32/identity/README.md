# Deux identités de retrait pour les sondes corrigées

C14 et C15 protègent le digest `trg/d32-probes@sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b`. La sonde corrigée attend jusqu’à la fin du test sur un flux persistant déjà établi. Elle conserve la limite initiale de quatre secondes avant la première trame. Les contrôles sans retrait [idle01](../../recovery/README.md) ne permettent pas de conclure à une reprise pendant la révocation.

Chaque nœud a un nouveau journal, un nouvel ArtifactTrustAssessment et un nouveau Deployment à zéro. Les trois ConfigMaps du plan, le ConfigMap immuable d’origine des preuves et trois Secrets immuables propres à chaque essai complètent les dix objets de préparation. La clé de la source, celle du contrôleur et celle des reçus de l’agent sont générées séparément. Le suffixe des noms est `-i14` ou `-i15`. Le nouveau sélecteur vise uniquement la valeur correspondante de `trg31.io/target`. Les noms historiques `target` et `target-b` gardent leur retrait et leurs deux politiques. Les nouveaux identifiants Kubernetes sont obtenus des reçus de création avant l’activation. Les clés lient l’image, les UID, le nom de la charge, le journal et l’identité du cluster par la chaîne de décision existante.

Les trois namespaces, les Services, le certificat TLS et les comptes de service restent ceux du laboratoire. Les noms admis dans les rôles temporaires changent, les verbes restent les mêmes. Les six modèles techniques sont modifiés au repos par préconditions JSON Patch sur UID, resourceVersion, spec et chaque valeur remplacée. État de l’agent, répertoire bpffs et porte de démarrage utilisent le nom du nouveau pilote sur le seul hôte cible. Les états des anciens essais restent distincts.

## Projection hors ligne

Les commandes s’exécutent depuis ce dossier. Le répertoire privé de travail contient les entrées épinglées des pilotes précédents, les archives C11 et C13 ainsi que le contexte du premier observateur. Les [sources Renewal3](../../renewal3/README.md) doivent d’abord avoir produit le contexte A dans `../../renewal3/.local/ctx01/A`.

```powershell
python -I -B build.py --root $work --out $newBuildDir
python -I -B test_build.py $work
python -E -P -B test_identity.py $work
```

Le test des images vérifie les empreintes des trois contextes d’entrée, les deux suffixes de journal et le rejet d’un ancien nom. Il utilise un compilateur Go local uniquement pour les fonctions de sélection. Les tests Go de l’ensemble des composants restent intégrés à la construction Linux. Le rendu d’identité teste en mémoire les changements d’image, les collisions d’UID, les changements de clé, de volumes et d’occupation. Les données de ces tests ne sont pas des acquisitions.

Construire les trois contextes `control`, `agent` et `observer`, dans les dépôts `trg/idle32-<rôle>`. Pour l’observateur fournir `REGISTRY` comme argument de construction, sans identifiant d’accès. Le fichier privé `$images` contient ces trois clés et les trois références complètes par digest. Les binaires du signataire et de la porte initiale restent épinglés sur leur version C02. Le programme eBPF et le traitement des décisions restent ceux de Renewal3. Les références aux ConfigMaps changent dans le contrôleur, le webhook, l’observateur et l’agent.

## Réservation et liaison

Créer les fichiers dans des dossiers privés neufs hors du dépôt. Exécuter un seul pilote à la fois sur un périmètre AKS déjà autorisé, avec le contrôle d’identité et les droits temporaires du laboratoire. Pour C15 ajouter aux deux appels Python `--copies14 $shaA14 $shaB14` après la vérification des deux copies et la clôture opérationnelle de C14.

```powershell
python -E -P -B identity.py seed --root $work --images $images --n 14 --out $seed14
# Après réservation privée et réception des deux projections
python -E -P -B identity.py bind --root $work --images $images --n 14 --seed $seed14 --receipts $receipts14 --out $c14
python -E -P -B ../launch/build_idle.py bind $c14
```

Pour la réservation, transférer exclusivement les fichiers indiqués par `seed` au transport privé et exécuter `bash reserve.sh reserve` avec `KUBE_SYSTEM_UID` déjà vérifié. Le fichier `05-private.json` contient les trois clés privées. Éviter les traces de commande et toute copie dans le dépôt, une archive publique ou le dossier de rejeu. Réserver le flux standard au tar encodé en base64, séparer les diagnostics. Les deux pièces à conserver sont `created.json` et `idle.json`. Le mode `read` ne sert qu’à récupérer les reçus après confirmation de la création. En cas d’erreur partielle, contrôler les identités avant toute autre action. Ne jamais substituer une clé, une ancre ou un UID pour permettre le démarrage.

Pour une prélecture, transmettre seulement `basis.json` et `scope.sh` puis lancer `bash scope.sh before`. Cette commande ne modifie aucun objet. Le retrait des précédents pilotes est revérifié lors du lancement. Le [lanceur](../launch/) et le [rejeu indépendant](../audit/) restent nécessaires pour établir la réalité du trafic, du retrait et de la restauration. Le succès de la réservation ne délègue aucune de ces conclusions au contrôleur.
