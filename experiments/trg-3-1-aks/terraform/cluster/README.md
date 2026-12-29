# AKS privé dédié à la campagne

## Limite de ce lot

Le module prépare un cluster pour la seule campagne `trg31aks-19d3b7b-261229`. Le groupe existant est lu par source de données. Le module ne crée, n’importe, ne retague et ne supprime aucun groupe existant. AKS crée son propre groupe de nœuds, qui doit être neuf. Le groupe de campagne héberge les nouvelles ressources, dont un rôle temporaire optionnel. Les deux états de la fondation et du cluster restent indépendants. Aucun manifeste de charge ou accès à l’API Kubernetes dans ce module.

La seule validation statique prévue s’effectue dans le job Azure isolé. Elle ne requiert ni reçu d’admission, ni téléversement d’un état local.

```sh
terraform init -backend=false -input=false
terraform validate
```

Utiliser Terraform 1.8 ou ultérieur de la série 1.x. La [définition du fournisseur AKS](https://github.com/hashicorp/terraform-provider-azurerm/blob/v4.70.0/website/docs/r/kubernetes_cluster.html.markdown) est épinglée à AzureRM 4.70.0. Contrôler et conserver les sommes de contrôle du fournisseur produites dans Azure. L’initialisation réelle du [backend AzureRM](https://developer.hashicorp.com/terraform/language/backend/azurerm) exige un compte explicitement admis fourni dans le gestionnaire Azure, un conteneur privé `tfstate`, Entra ID et la clé `cluster.tfstate`. Vérifier l’authentification sans clé partagée et l’isolation des droits de verrouillage et d’écriture de l’état.

Les valeurs sensibles peuvent persister dans les états et les plans même si la sortie du terminal est masquée. Les artefacts de travail restent sur Azure sous accès restreint. Aucun état, plan binaire, kubeconfig, identifiant de personne, identifiant Azure, fichier d’admission ou paramètre privé ne doit être publié. Utiliser uniquement des identités approuvées et temporaires. Le collecteur ne reçoit aucun accès à `tfstate`.

## Contrat et identités

Le gestionnaire doit fournir séparément `subscription_id`, `tenant_id`, `plan_sha256`, `admission_file` et `admission_sha256`. Les deux derniers champs désignent le chemin privé éphémère d’un document JSON et son empreinte en hexadécimal minuscule. L’empreinte attendue doit provenir du gestionnaire d’admission indépendant, avec autorisation vérifiée hors Terraform. Un fichier et sa somme fabriqués par le même processus non contrôlé ne constituent pas une autorisation. Ne fournir aucune valeur de substitution.

Le module attend les propriétés suivantes du reçu. La décision positive expire au plus tard quinze minutes après émission. Elle est vérifiée à la planification et à l’ouverture effective de la garde Terraform. Protéger également l’exécution des plans sauvegardés et refuser tout changement de préfixe du registre.

| Champ | Vérification |
|---|---|
| `schema`, `decision`, `campaign`, `plan_sha256` | `trg.aks.admission/1`, `ADMIT`, campagne ci-dessus et empreinte de la matrice admise |
| `actor_id`, `tenant_id`, `group_id` | Identités de l’acteur Azure, du tenant et du groupe appartenant à l’abonnement admis |
| `cluster_id`, `network_id`, `collector_id`, `registry_id`, `append_role_id` | Identifiants ARM complets de la cible attendue et des droits vérifiés. Les identifiants des ressources neuves désignent les chemins réservés avant création |
| `started_at`, `issued_at`, `valid_until`, `stop_at` | Heures UTC au format RFC 3339, origine historique de l’autorisation, émission, fin d’admission et arrêt. La fin doit précéder les deux plafonds de campagne |
| `controls` | Ensemble des clés de `local.checks` dans `admission.tf`, toutes booléennes vraies sous preuve externe |
| `compute` | `vm_size`, `node_count`, `max_pods`, `kubernetes`, `os_sku`, `tier`, `os_disk_gib`, `snat_ips`, `node_resource_group` conformes à la configuration |
| `network` | `vnet`, `nodes`, `pods`, `services`, `dns` égaux aux plages réservées et à l’adresse de service prévues |
| `bootstrap` | `enabled` doit correspondre à `bootstrap_command`. En cas d’ouverture temporaire, exiger `temporary_only` vrai et `principal_id` égal à `bootstrap_principal_id` |
| `budget` | Montants numériques `spent_usd`, `scheduled_usd`, `teardown_usd`, `forecast_total_eur`, booléen `review_30_eur`, durées en secondes `used_seconds`, `scheduled_seconds`, `teardown_seconds` |

La somme dépensée, engagée et réservée au retrait reste plafonnée à 75 USD. Le tag d’alerte de 30 EUR du groupe reste intact et son dépassement projeté exige une nouvelle revue explicite. Figer le taux de conversion et l’origine des tarifs dans le reçu externe. Les sept jours et les 72 h de calcul couvrent aussi les préparatifs, les coûts déjà engagés et le retrait. Le module ne sait ni mesurer les dépenses réelles ni arrêter une ressource à échéance. Le gestionnaire doit surveiller les crédits, l’expiration, les plafonds, la sauvegarde et le retour sûr, y compris en cas d’échec partiel de Terraform. Un reçu de 15 minutes autorise l’ouverture de la garde uniquement. Les déploiements et tranches nécessitent des contrôles continus indépendants.

## Cible, capacités et réseau

- Deux nœuds `Standard_D4as_v7`, disques système gérés de 64 Gio chacun, maximum de 110 Pods par nœud, sans autoscaling. Plan de contrôle Free, Kubernetes 1.35.10 et [Ubuntu2404](https://learn.microsoft.com/en-us/azure/aks/upgrade-os-version). La disponibilité de la version et du SKU en France Central, les quotas, les capacités et les prix doivent être prouvés avant admission. Aucune substitution implicite. La version d’OS reste contrôlée pendant la courte fenêtre de mesure. Vérifier le niveau de correctifs de l’image et arrêter sur dérive.
- [Cluster privé](https://learn.microsoft.com/en-us/azure/aks/private-clusters), DNS géré, comptes locaux coupés, RBAC Entra, aucun FQDN public du serveur API ni IP publique de nœud. VNet et sous-réseau réservés, sans peering, passerelle ni liaison externe. L’admission doit vérifier les conflits d’adresses et la propriété des plages, sans réemploi de ressources antérieures. L’identité de contrôle reçoit Network Contributor sur ce seul VNet.
- [Azure CNI Overlay et Cilium géré](https://learn.microsoft.com/en-us/azure/aks/azure-cni-powered-by-cilium) assurent le plan de données. L’absence de service facturé supplémentaire ne prouve aucune visibilité Hubble ni aucune capacité d’attachement d’agent. Qualifier les preuves et les droits sur la cible réelle avant la première charge.
- La sortie implicite du sous-réseau est désactivée. Le répartiteur Standard géré offre une sortie SNAT avec une nouvelle IP à budgéter. Le groupe de sécurité refuse les entrées Internet. La sortie explicite ne constitue pas un filtrage applicatif. Refuser toute charge avant vérification des politiques d’isolement, du refus des destinations externes et des métadonnées cloud, de l’absence de Service public, de l’interdiction d’accès au réseau hôte et de la protection du namespace de collecte. Les sondes restent bornées aux seuls chemins internes autorisés.
- Compter séparément nœuds, disques système, disques CSI conservés, IP, répartiteur, éventuelle sortie réseau, DNS privé, registre et rétention des copies. Conserver un budget et des droits de retrait indépendants du cluster.

## Droits et révocation du démarrage

Le kubelet reçoit [AcrPull](https://learn.microsoft.com/en-us/azure/aks/cluster-container-registry-integration) uniquement sur le registre de campagne en mode RBAC classique. Refuser ABAC ou les comptes administrateurs activés. Contrôler hors Terraform le résultat de chaque extraction par digest.

L’identité `trg-collector` reçoit un seul [lien fédéré](https://github.com/hashicorp/terraform-provider-azurerm/blob/v4.70.0/website/docs/r/federated_identity_credential.html.markdown) sur l’émetteur OIDC du cluster pour `system:serviceaccount:trg-aks-system:trg-collector`. La fédération suit les [règles Workload ID](https://learn.microsoft.com/en-us/azure/aks/workload-identity-deploy-cluster). Le compte de prétest conserve sa fonction séparée. Le collecteur reçoit le rôle de lecture et écriture des blobs défini par la fondation sur les deux conteneurs de preuve et sur le conteneur de progression. La seule permission relative aux sources est la lecture. Les écritures conditionnelles, la protection de rétention et la cohérence des copies restent nécessaires indépendamment des rôles. Vérifier également l’absence de droits hérités incompatibles.

Le canal [AKS Run Command](https://learn.microsoft.com/en-us/azure/aks/access-private-cluster?tabs=azure-cli) est fermé par défaut. Si l’entrée directe est impossible, seule une décision expresse permet `bootstrap_command=true` avec l’identifiant d’objet du principal de service d’orchestration. Le rôle temporaire de lecture de la ressource, d’appel et de lecture du résultat est assigné à ce cluster seul. Les permissions héritées ou d’administration supérieures ne sont pas filtrées par ce rôle. Vérifier leur périmètre avant ouverture. Ce canal est privilégié et doit rester hors collecte.

Après l’entrée initiale, exiger une nouvelle décision de fermeture avec `bootstrap_command=false` et `bootstrap_principal_id` vide. Vérifier que le rôle et son attribution temporaires sont retirés et que l’option est effectivement coupée côté ARM. En cas d’interruption de l’ouverture, le gestionnaire doit fermer le canal et retirer l’autorisation par la procédure de secours avant toute reprise. Le refus d’une admission ne doit jamais empêcher un retour sûr déjà autorisé.
