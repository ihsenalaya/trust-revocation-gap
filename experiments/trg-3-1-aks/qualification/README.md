# Première qualification d’Azure Disk sur AKS privé

Ce helper s’exécute dans une ACI Linux privée sous Python 3.12 standard avec certificats racines. Les seuls échanges de l’ACI sont l’identité managée IMDS et les appels ARM au cluster désigné. Aucun client Kubernetes, profil de connexion ou téléchargement de justificatifs sur le poste. Le code ne choisit pas de contexte implicite. Il ne modifie aucun contrôle réseau et ne crée aucune ressource d’application. Le [service Run Command](https://learn.microsoft.com/en-us/azure/aks/access-private-cluster) crée ses propres Pods temporaires, y compris pour un inventaire de lecture. Les opérations du helper ne sont pas un test scientifique.

## Prérequis indépendants

- Vérifier les sources et leurs empreintes depuis Azure, avec les dossiers voisins `storage`, `bufferimage` et `qualification`. Vérifier l’image ACR construite depuis le commit exact, son digest et le droit de tirage du kubelet. Le déploiement s’appuie sur les scripts et le modèle de volume associés à cette même version.
- Armer la garde indépendante, le verrou d’exclusion, le refus budgétaire et la limite UTC **avant** de lancer ces tâches. L’identité de la tâche ne possède pas le droit d’arrêter le cluster. Une échéance atteinte, une réponse perdue ou une preuve incomplète doit amener le superviseur à arrêter le calcul et suspendre toute nouvelle tranche. Le plafond de 256 Gio inclut la conservation du disque après l’arrêt.
- Employer une seule identité managée dédiée, sur le seul AKS du groupe et de la région attendus. Les variables privées obligatoires sont `ARM_SUBSCRIPTION_ID`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` et `TRG_UTC_LIMIT` au format UTC `YYYY-MM-DDTHH:MM:SSZ`. Le pilote contrôle l’identité effective, le groupe, le registre, le tenant et les droits hérités avant même l’inventaire. Aucune valeur secrète ne passe en argument.
- L’exécution de `python3 -I -B -S qualification/permissions.py` produit les actions ARM nécessaires et les DataActions séparées en lecture et complément de qualification. Elle n’accorde aucun droit. Les [permissions Azure par ressource](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/containers#microsoftcontainerservice) doivent être examinées sur le cluster exact. Les verbes ARM de commande seuls ne garantissent pas l’autorisation des commandes Kubernetes. Le helper obtient par IMDS le jeton Azure Resource Manager et un jeton distinct pour le serveur Entra AKS comme dans [Azure CLI](https://github.com/Azure/azure-cli/blob/dev/src/azure-cli/azure/cli/command_modules/acs/custom.py#L3169-L3174). Le second accompagne le champ clusterToken de [Run Command 2025-10-01](https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/run-command?view=rest-aks-2025-10-01). Aucune autorisation cluster-admin, aucune permission générique bind ou escalate, aucune lecture de secrets ni accès exec.
- Limiter le complément en écriture au créneau prévu. Le droit Azure write peut couvrir plusieurs verbes API et des objets autres que le nom de la recette. Le programme limite les requêtes à son propre jeu de ressources. Les permissions natives de création de rôles et de bindings demandent une vérification d’élévation par l’API. Un échec arrête la recette. Ne pas élargir automatiquement les rôles. Le pilote devra désactiver Run Command et retirer les attributions temporaires par ses propres contrôles de retour sûr.

## Droits temporaires et contrôles de délégation

Le format historique sans argument conserve la liste fusionnée. Pour créer deux attributions distinctes, employer `python3 -I -B -S qualification/permissions.py --scopes`. Les champs actions et read désignent les appels ARM et la lecture d’inventaire au seul ID du cluster. Le champ additional contient cinq droits de portée cluster pendant le créneau de qualification. Le champ namespace_additional contient neuf droits temporaires à attribuer au seul [périmètre du namespace](https://learn.microsoft.com/en-us/azure/aks/entra-id-authorization) `<ID-AKS>/namespaces/trg-aks-system`. Les DataActions sont à distinguer du périmètre assignable du rôle Azure. La lecture des objets de travail de tous les espaces doit rester possible pour repérer les charges étrangères. Si l’autorisation n’est pas effective à l’échéance, ne pas la remplacer par une attribution générale.

| Règle confiée au SA | DataAction nécessaire pour le principal qui délègue | Portée de cette autorisation |
|---|---|---|
| get, patch du PVC trg-buffer | persistentvolumeclaims/read, persistentvolumeclaims/write | lecture d’inventaire, écriture sur le namespace |
| get du Pod de qualification | pods/read | lecture d’inventaire |
| get de la classe dédiée | storage.k8s.io/storageclasses/read | cluster |
| get des PV | persistentvolumes/read | cluster |
| list des nœuds | nodes/read | cluster |

Chaque DataAction du tableau porte le préfixe `Microsoft.ContainerService/managedClusters/`. Les six opérations ont des contrôles positifs explicites par `kubectl auth can-i`. Les droits de modification du namespace lui-même, de la classe, du ClusterRole et du ClusterRoleBinding, ainsi que l’autorisation de suppression des ClusterRoleBindings, restent nécessairement au niveau cluster. Ces droits sont puissants au-delà des objets de la recette. Les retirer à la fin du créneau même en cas d’échec et vérifier le retour aux attributions prévues.

Les réponses positives aux contrôles de verbes n’établissent pas que le serveur acceptera les rôles. Dans Kubernetes amont, le [résolveur de permissions des rôles](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/registry/rbac/rest/storage_rbac.go#L92-L114) s’appuie sur les liaisons RBAC natives pour [contrôler l’absence d’élévation](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/registry/rbac/validation/rule.go#L45-L79). Une autorisation accordée par un autre moteur peut ne pas y figurer. Le helper vérifie donc l’admission réelle du corps de chaque objet avec [kubectl create --dry-run=server](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/). Il vérifie d’abord le ClusterRole avant toute écriture de recette, puis le Role dès la création du namespace. Il vérifie les deux bindings après création de leurs rôles et avant la classe, le PVC et tout binding actif. Une réponse manquante ou négative bloque la suite et laisse les objets déjà créés, le cas échéant. Le helper n’ajoute ni bind ni escalate. Un succès déclare la liste des quatre contrôles dans server_dry_runs. Il reste à démontrer leur acceptation sur la cible réelle.

## Étape de lecture

```bash
python3 -I -B -S qualification/test_run.py
python3 -I -B -S qualification/run.py inventory /dev/shm/inventory.json
```

Le premier programme ne simule que des données en mémoire. Le second contrôle l’ID Azure exact et le resourceUID de l’AKS, l’état en service, les paramètres privés, Entra, le profil Cilium, le pilote disque et le pool. Il soumet un inventaire fermé. Le pod temporaire de [l’espace aks-command](https://learn.microsoft.com/en-us/troubleshoot/azure/azure-kubernetes/connectivity/resolve-az-aks-command-invoke-failures) est identifié séparément. Le flux de commande comprend seulement les champs utiles et les résultats des contrôles de droits. Il ne demande ni variables ni secrets des Pods. Les identifiants techniques bruts éventuellement contenus dans le résultat ARM restent dans ce périmètre privé. La sortie du helper contient des empreintes et des états limités.

L’inventaire exige deux nœuds prêts sans pression, les namespaces natifs et celui de la commande, des racines système connues, des liens de propriété par UID, des images MCR et l’absence de PV, PVC, classe et rôles de qualification préexistants. Un nom inconnu de composant géré peut entraîner un refus prudent. Examiner le résultat privé avant de qualifier tout nouveau composant. L’empreinte des objets observés exclut les Pods de commande éphémères. La lecture couvre les Pods, ReplicaSets, StatefulSets, Deployments, DaemonSets, ReplicationControllers, Jobs et CronJobs. Elle ne constitue pas un instantané transactionnel, une analyse du contenu des images ou une preuve d’absence de processus hôtes. Le verrou externe empêche les changements concurrents.

L’inventaire peut passer avec `bootstrap_ok=false` si les permissions d’écriture restent absentes. Une réponse ambiguë aux contrôles de privilèges excessifs entraîne un refus. Le champ `auth_mismatches` contient les indices depuis zéro dans `inventory.auth()`. Le contrôle vise des permissions précises et ne remplace pas l’examen des attributions par le pilote.

## Scellement et qualification

Conserver le reçu privé complet de l’inventaire dans les deux copies et les relire avant d’armer la seconde étape. Le fichier optionnel est écrit exclusivement sur tmpfs à un nom inédit et contient du JSON canonique sans saut final. Le champ `result_sha256` est calculé sur l’objet sans ce champ. L’empreinte externe, elle, couvre les octets complets, ce champ inclus. La sortie standard est une seule ligne terminée par un saut de ligne. L’empreinte du contenu ne remplace ni l’autorisation ni la preuve externe de deux lectures.

Le superviseur fournit à la seconde ACI les valeurs suivantes depuis ses deux relectures concordantes.

- `TRG_INVENTORY_B64` contient les octets canoniques complets en base64 standard.
- `TRG_INVENTORY_RECEIPT_SHA256` correspond au SHA-256 de ces mêmes octets.
- `TRG_INVENTORY_SHA256` correspond au champ inventory_sha256 du reçu admis.
- `TRG_ACR`, `TRG_IMAGE` par digest, `TRG_COMMIT`, `TRG_GIB=128`, `TRG_APPROVED_MAX_GIB=256`, `TRG_LARGEST_BYTES` et `TRG_PEAK_BPS` sont les entrées contrôlées de [la recette du tampon](../bufferimage/README.md).

```bash
python3 -I -B -S qualification/run.py qualify /dev/shm/qualification.json
```

Une nouvelle lecture dans la seconde ACI doit retrouver l’inventaire admis depuis moins d’une heure et vérifier les permissions positives et négatives. Prévoir au moins 19 minutes avant l’échéance. Le helper exige encore 1 040 secondes disponibles avant la première création et 925 avant le lancement du Pod. Il crée en mode exclusif le namespace dédié, le SA, les deux rôles, la classe Standard SSD Retain, le PVC WaitForFirstConsumer, les deux bindings puis un seul Pod autonome. Chaque commande vérifie l’identité du cluster et du namespace. Aucun apply, aucune mise à jour de ressource préexistante. Les fichiers sont attachés à la commande dans un ZIP en mémoire. Le Pod peut effectuer une seule demande d’extension encadrée de 128 vers 256 Gio. Sa durée maximale est de 720 secondes. Le test du blocage producteur à 85 % utilise une occupation simulée.

Seuls les deux bindings de cette exécution sont retirés après observation d’un état terminal du Pod, avec UID et resourceVersion préalables, puis confirmation d’absence. Le helper ne supprime ni Pod, ni PVC, ni PV, ni namespace, ni données. La surveillance via [commandResults](https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/get-command-result?view=rest-aks-2025-10-01) n’accepte que le même hôte ARM, le même cluster et la même version. Le helper n’effectue aucune deuxième soumission en cas d’accusé perdu. Une erreur pendant une création groupée peut laisser un sous-ensemble des ressources et des bindings en place. Dans ce cas, conserver les justificatifs, vérifier les objets et leur propriété à part, interdire une relance automatique et laisser la garde externe arrêter le calcul.

Un reçu réussi lie `csi_raw` au contrôle original du disque, `receipt_sha256` à ces octets canoniques et `csi` à la synthèse indépendante du vérificateur de la recette. Il ne confirme pas le chiffrement ARM du disque. Le superviseur doit établir ce lien séparément avec l’ID de disque en minuscules et son empreinte, conserver les reçus sur les deux comptes et démontrer la révocation de ses droits temporaires. Le champ `external_stop_required=true` reste présent, même en cas de succès.
