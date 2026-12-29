# Admission du calcul AKS

L’autorité évalue les vingt préconditions de `terraform/cluster/admission.tf` sans exécuter Terraform, sans appel réseau et sans droit de modification des ressources. Le refus reste la décision par défaut. L’état d’un test logiciel, un code de sortie isolé, un coût encore inconnu ou une valeur manquante n’ouvrent aucune tranche.

## Deux phases successives

- `initial` ouvre uniquement les opérations de préparation effectivement demandées sur une plateforme dédiée. Une simulation d’arrêt réelle d’un calcul ACI dédié, une garde AKS indépendante activée, une horloge du travail Azure et les doubles lectures du stockage sont notamment exigées. Cette recette ne démontre ni l’arrêt d’AKS ni le fonctionnement du CSI ou de l’agent. Les modes admis sont `create`, `qualify` et `close-bootstrap`. Ce dernier est réservé à la fermeture de l’entrée temporaire. Les opérations de secours ne doivent jamais dépendre de l’obtention d’un nouveau permis.
- `science` exige en plus un arrêt AKS précédemment commandé et observé sous perte de progression, le retour en service sous contrôle, les inventaires et permissions sur la cible obtenue, les deux fenêtres nœuds actuelles, l’identité et le redimensionnement CSI, la restauration indépendante, les politiques et les qualifications de voie. Le mode `admit-batch` sélectionne seulement les prochaines positions de la tranche du préfixe vérifié. Au plus trois identifiants par tranche et une tentative active. Aucun rattrapage hors ordre.

L’épreuve ACI et la preuve AKS restent distinctes. Les tâches d’admission, les incidents, les recettes de restauration et les tests en mémoire ne remplissent aucune cellule scientifique. Le lot traite la matrice principale de 898 positions. La matrice additionnelle Kyverno conserve sa propre empreinte et ne peut pas lui être substituée.

## Commandes du gestionnaire Azure

Les exemples demandent des chemins privés distincts dans l’environnement Azure Linux autorisé. Aucun reçu privé n’est destiné à Git. Les tests de bord utilisent exclusivement de petites structures en mémoire. La commande d’horloge consomme 120 s et est réservée à un job ACI dédié et approuvé.

```sh
python3 -I -B -S control/test_admit.py
TRG_ADMIT_IN_AZURE=1 python3 -I -B -S control/clock.py NOM_JOB FICHIER_NEUF
python3 -I -B -S control/admit.py --diagnostic REÇUS DESTINATION --phase initial
TRG_ADMIT_IN_AZURE=1 python3 -I -B -S control/admit.py REÇUS EMPREINTE_INDEX DESTINATION --phase initial
TRG_ADMIT_IN_AZURE=1 python3 -I -B -S control/admit.py REÇUS EMPREINTE_INDEX DESTINATION --phase science
```

- Le diagnostic accepte un dossier partiel, p. ex. les projections `preflight.json`, `azure-jobs.json`, `verification.json`, `clock.json` et `stop-test.json`. Il rend toujours le code **3**. Les lignes `partial_checks` décrivent les vérifications structurelles possibles et ne certifient ni fraîcheur ni autorisation. Les états `MISSING`, `REJECTED` et `UNANCHORED` indiquent respectivement la première pièce manquante, une contradiction ou une apparente conformité sans ancrage.
- L’évaluation normale rend le code **3** pour un refus, y compris si l’index manque ou diverge. `decision.json` contient les vingt états et les actions nécessaires. Un incident d’exécution ou une destination non neuve rend un code d’erreur et aucune sortie ne peut être retenue.
- Le code **0** exige les vingt contrôles réussis, deux lectures logiques des critères depuis le même instantané et un reçu encore frais. L’unique fichier privé `admission.json` autorise alors la phase indiquée. La sortie standard indique ses empreintes, jamais un identifiant Azure ou un secret. Le gestionnaire doit vérifier la sortie, le code de fin, les deux empreintes et le contenu du reçu avant affichage ou transmission d’une décision. L’empreinte d’un fichier partiel n’est jamais exploitable.

## Contrat de confiance

Le gestionnaire indépendant fait les lectures ARM, Entra, emploi, prix et stockage en amont. Il produit dans Azure un instantané non réinscriptible contrôlé sur les deux comptes. Il inclut uniquement les champs nécessaires de ses réponses contrôlées. L’entrée `index.json` contient `schema=trg.aks.inputs/1`, `campaign`, `phase`, `plan_sha256`, un `nonce` aléatoire de 32 chiffres hexadécimaux neufs, `as_of`, `expires_at` et `files`, dictionnaire du nom simple de chaque pièce vers son SHA-256 en minuscules. Ne pas indexer l’index lui-même. Pas de sous-répertoire ou de lien symbolique. Les heures de décision sont UTC RFC 3339 terminées par Z. L’index est valable au plus quinze minutes. Les reçus d’admission ont une durée maximale de cinq minutes, réduite à la validité résiduelle de l’index.

Le SHA-256 attendu doit venir d’un canal de contrôle indépendant du dossier reçu. La correspondance des octets ne certifie pas la véracité d’un export fabriqué, d’un export ancien réétiqueté ou de sa provenance. L’authentification de l’autorité, le transport depuis Azure, la simultanéité des lectures, l’exhaustivité des listes et la non-réutilisation du nonce relèvent du gestionnaire. Refuser toute sélection partielle ou tout index recalculé par le demandeur. Aucun champ d’identité n’est pris dans la sortie publique. Ne jamais déposer de jeton, clé, configuration de connexion ou donnée d’utilisateur dans le dossier reçu.

## Pièces des contrôles

La projection requise est volontairement stricte. Les fichiers suffixés `.json` sont des objets JSON sans clé répétée. Les critères de lecture et les noms exacts des champs sont ceux des fonctions homonymes de `Gate` dans `admit.py`. En présence de plusieurs pages, le collecteur doit d’abord les rapprocher et prouver le terme de pagination. La clé `nextLink` finale vaut explicitement null. Conserver les attestations d’opérations passées séparément des instantanés frais.

| Contrôle | Entrées et vérification |
|---|---|
| private_tfstate | `accounts.json` décrit les deux comptes, leurs propriétés TLS et de clés et leurs conteneurs. Vérifier tfstate privé, Entra et rédacteur autorisé. Vérifier les deux plans de fondation sans mutation et les recettes des fichiers de preuves initiaux. |
| fresh_identity | `identity.json` contient campagne, phase, mode, compte, contexte Azure et identités épinglées. `group.json` est la lecture de la ressource et de ses tags. |
| address_space_reserved | `network.json` réunit réservation et préfixes des réseaux existants. À la création, `comparison_sha256` peut lier le constat expurgé `network-overlap.json` en remplacement de la liste des réseaux. Refus de chevauchement avec un réseau tiers. |
| no_external_link | Le même relevé doit exclure liens, routes étrangères, passerelles et services exposés. Après création, `vnet.json` atteste le VNet attribué. |
| no_name_collision | `ownership.json` réunit les ressources de campagne et le statut du groupe de nœuds. À la création, son absence est exigée, avec `target-presence.json` et `target-history.json` distincts. Toute action antérieure non limitée à la lecture bloque la création. Ensuite, contrôler ses propriétaires. |
| target_inventory | `target.json` lie les chemins ARM, les paramètres réseau et calcul et les SHA-256 des quatre sources du module local. Après création, vérifier aussi `cluster.json` sur l’API privée, les comptes locaux, le pool, Cilium et les versions. |
| version_available | `versions.json` indique la région et les versions stables disponibles, avec `patchVersions` et `isPreview` explicites. |
| sku_available | `skus.json` détaille les capacités effectives, la génération, la région et les restrictions. |
| quota_approved | `quota.json` rapproche limites et consommation régionales, famille de VM, IP publique de sortie et répartiteur. |
| acr_rbac_no_admin | `acr.json` doit confirmer les droits classiques sans utilisateur administrateur ou extraction anonyme. |
| private_access_or_bootstrap | `access.json` lie la portée, le trajet privé ou l’unique principal temporaire et les droits ARM et Kubernetes prévus par `qualification/permissions.py`. Les seuls droits d’appel de commande ne suffisent pas à une recette CSI. En fermeture, vérifier le seul retrait prévu. Avant science, exiger la fermeture constatée. |
| rbac_review | `permissions.json` lie le rôle personnalisé de lecture et écriture de blobs et la séparation des acteurs. Refuser tout héritage incompatible ou permission non examinée. Les deux copies du reçu `qualification.json` et `qualification-b.json` donnent les essais effectifs après création. |
| isolated_workloads | `isolation.json` liste les éventuelles expositions et lie les octets de `workload.json`. Avant science, refuser sans observations des refus et du témoin et sans suspension de la réconciliation. |
| clock | `clock.json` exige 481 lectures primaires UTC encadrées, 250 ms, au moins 120 s et 5 000 000 ns au plus. Avant science, exiger `inventory.json`, `a-nodecheck.json`, `b-nodecheck.json`, `nodecheck-manifest.json` et `nodecheck-job.json`. Les clés HMAC restent aux Jobs de vérification. Recalculer les bornes sur les deux VM. |
| storage_and_restore | Revoir la recette ACI sur trois segments, puis contrôler pour la science le relevé brut `csi_raw` de la qualification, sa filiation avec `inventory-receipt.json` et `inventory-receipt-b.json`, et le reçu séparé `csi-restore.json` issu de B avec chiffrement confirmé. |
| double_copy | Vérifier les deux conteneurs de preuve et l’égalité octet à octet de `a-plan.jsonl` et `b-plan.jsonl`. |
| rollback | `stop-test.json` pour ACI puis `stop-aks.json` pour la science. Exiger une cible dédiée, LOST_PROGRESS, le dernier progrès, la demande d’arrêt après 15 à 20 minutes, une fin Stopped confirmée sous cinq minutes après la demande et une vérification affirmative. `stop-rights.json` lie l’autorité distincte au cluster et aux seuls droits de lecture et d’arrêt. |
| cost_review | Réconcilier `budget.json`, `ledger.json`, `tariff.json`, `fx.json`, `work.json`, `workload.json` et, si nécessaire, `review30.json`. |
| watchdog | `workflow.json` contient la définition ARM activée. La comparer à `terraform/safety/watchdog.json` en contrôlant l’identité injectée. Vérifier la cible, la lecture du bail, l’échéance et les octets de `lease.json`, `head.json`, `head-b.json`. |
| sealed_plan | Vérifier l’empreinte de référence, l’ordre, les identifiants, le préfixe courant et le travail disponible. Avant science, le reçu `lane.json` doit se rattacher à ce même préfixe et à la même cible, avec preuves de qualification vérifiées et aucune lacune. |

## Temps, coût et arrêt

`budget.json` exige le schéma `trg.aks.budget/1`, le booléen strict `authorizes_aks=true`, un index externe vérifié et des justificatifs complets. Une estimation partielle de schéma `trg.aks.partial-metering/1` ne peut jamais l’autoriser. Le budget fournit les montants en microdollars entiers par poste dans `meters`. Les champs `spent_microusd`, `next_microusd`, `reserve_microusd` couvrent au minimum calcul, disques, réseau, stockage, registre et garde indépendante. Le budget, les écritures de suivi et les estimations doivent tenir compte des factures retardées, des dépenses déjà engagées, des coûts de retrait et de rétention. Une absence de données tarifaires ou de rapprochement interdit toute autorisation. Le taux de change est exprimé en millionièmes d’euro par dollar. Le produit est arrondi au micro-euro supérieur. Au-delà de 30 EUR, la revue explicite doit porter sur l’empreinte JSON canonique du devis exact. Aucun dépassement de 75 USD n’est autorisé.

Le cumul des secondes déjà consommées, de la tâche réservée et du retrait sûr ne peut excéder 259 200 s. Le calcul de décision conserve le début fixé au 29 décembre 2026 à 22 h UTC et l’expiration au 5 janvier 2027 à 22 h UTC. Toute échéance antérieure du bail ou de la garde s’impose. Une liste vide, un préfixe ambigu, une tentative déjà ouverte ou un trop petit délai de retrait interdit le calcul. Un simple heartbeat ne prouve aucune progression. L’orchestrateur doit continuer de vérifier le budget, le bail, l’absence d’autre charge, l’intégrité des preuves et le retour effectif à l’arrêt. Cette autorité de lecture ne remplace jamais le mécanisme indépendant de coupure.
