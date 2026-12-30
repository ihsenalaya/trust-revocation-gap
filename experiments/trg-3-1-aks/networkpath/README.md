# Gestion privée d'un AKS existant sans Run Command

**Extension distincte, non autorisée au déploiement.** Aucune ressource du module validé `terraform/cluster` ne change. Le nouveau dossier a son propre état privé `private-path.tfstate`. Il suppose un AKS privé déjà inventorié, un VNet existant et l'autorisation indépendante d'y ajouter un seul sous-réseau dédié. La sonde lit exclusivement le namespace `kube-system`. Elle ne réalise ni le déploiement des expériences ni la qualification CSI.

## Deux obstacles à la mise en service

Le contrôle `control/admit.py.no_external_link` attend `gateways=[]`. La passerelle NAT doit figurer dans l'inventaire réel. Même réservée aux sorties, elle n'est pas compatible avec ce contrôle sans revue et avenant exprès. La vérification `no_name_collision` exclut par ailleurs un VNet de même nom avant création. Cette recette postérieure à la création ne peut donc pas servir de preuve anticipée de route privée au premier déploiement. Ne pas renseigner `direct_route=true` sur la foi d'un plan Terraform.

L'interdiction de supprimer rend la durée de facturation indéterminée. Un calcul sur trente jours n'autorise pas une dépense perpétuelle. En l'absence d'une borne de financement démontrée pour toute la conservation, conserver ce scénario au stade documentaire. Aucun mécanisme de suppression automatique n'est fourni.

## Périmètre technique

| Objet | Contrainte vérifiée |
|---|---|
| Réseau | Seul VNet `vnet-trg31aks-19d3b7b-261229`, plage 10.182.0.0/20 et sous-réseau des nœuds 10.182.0.0/24 inchangé. Pas de peering, route personnalisée ou DNS tiers. |
| ACI | `trg-private-aci`, 10.182.1.0/28, délégation exclusive à Microsoft.ContainerInstance/containerGroups. Un conteneur Linux par digest, 1 vCPU et 1,5 Gio. Aucune écoute ni adresse publique du job. Pas de volume, redémarrage, commande injectée ou secret utilisateur. |
| Sorties | Une NAT Standard et une IPv4 Standard statique associées au seul sous-réseau ACI. Aucun branchement au pool de nœuds. Ces objets sont facturés séparément. |
| Isolation | NSG dédié avec refus entrant intégral, DNS Azure sur TCP et UDP 53, IMDS TCP 80, TCP 443 vers le seul /32 du serveur API, les balises AzureContainerRegistry et Storage.FranceCentral. Refus de toutes les autres sorties, y compris vers les autres nœuds. Les balises de service couvrent plusieurs comptes. Elles ne constituent pas une liste de noms de registres. |
| DNS privé | Serveur Azure 168.63.129.16, liaison existante unique au VNet, enregistrement A exact dans la zone privée du groupe de nœuds. La sonde vérifie que toutes les réponses correspondent à l'adresse approuvée. Le client TCP se connecte uniquement à ce /32, avec SNI et validation du nom par TLS. |
| Identité | `uai-trg31-private` pour la sonde et l'extraction de son image. Aucun rôle n'est créé par cette extension. L'autorité distincte doit vérifier la lecture de namespace sur le seul AKS et la seule action de tirage sur l'ACR. L'autorisation Azure de lecture des namespaces peut dépasser celui interrogé. La sonde n'effectue qu'un GET fixe. |
| Cible | AKS `aks-trg31-19d3b7b`, compte local et Run Command désactivés, Entra avec Azure RBAC, digest de l'UID ARM, FQDN privé et adresse de l'endpoint vérifiés. |

La délégation et la NAT concernent le même sous-réseau dédié. Le choix du NAT suit le modèle de [déploiement ACI en réseau virtuel](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-vnet) et de [sortie par NAT](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-nat-gateway). Une extraction d'image ACR privée utilise une [identité managée](https://learn.microsoft.com/en-us/azure/container-instances/using-azure-container-registry-mi). Vérifier sur l'offre réellement disponible la prise en charge des identités, des balises NSG, de la délégation et de la région. Si les dépendances ACI ne passent pas à travers les règles strictes, documenter le refus et réexaminer la solution. Ne pas ouvrir Internet de façon générale.

La CA du serveur API doit provenir d'un canal de confiance autonome et approuvé. Le module attend uniquement son certificat PEM public et son empreinte. Il n'appelle aucune API de récupération de kubeconfig. En son absence, l'accès est bloqué. Le jeton Entra destiné à l'API AKS est obtenu depuis l'identité ACI, utilisé en mémoire puis abandonné. Le reçu distingue l'UID du cluster issu de la revue ARM et l'UID du namespace observé par le GET. Vérifier ce dernier par rapport à l'inventaire de qualification. Un certificat présenté spontanément par le serveur ne constitue pas une ancre de confiance.

## Coût marginal à réserver

Tarifs communiqués pour le relevé Azure Retail Prices du 30 décembre 2026 UTC, NAT Gateway Standard Global 0,045 USD/h et 0,045 USD/Go traité, IPv4 Standard statique France Central 0,005 USD/h. La composante fixe atteint 0,050 USD/h. Le calcul nominal donne **8,40 USD sur 7 jours** et **36,00 USD sur 30 jours**, même si le calcul est interrompu. À durée non bornée, ces deux ressources seules atteindraient 75 USD en 1 500 heures, avant tout autre coût. Aucun tarif constaté sur facture n'est déduit de ces prix publics.

Le vérificateur utilise des microdollars entiers et un horizon fourni de `retention_seconds` supérieur ou égal à 30 jours. Il arrondit le nombre d'heures au supérieur et ajoute une heure de marge, soit 36,05 USD fixes à 30 jours. Ajouter les Go traités, les vCPU et la mémoire ACI avec une marge de 2 Gio, la construction d'image, les journaux, les transactions, le DNS, les éventuels transferts et les frais annexes. Conserver le coût déjà engagé dans `committed_microusd`. Vérifier séparément le seuil de revue de 30 EUR, les 75 USD cumulés et les 72 h de calcul avec le gestionnaire de consommation. Le montant `minimum_reserve_microusd` est une ventilation pour le contrôle externe. Ne pas réserver deux fois les mêmes postes. La période de travail `work_until` ne met pas fin à la facturation. L'estimation de conservation doit être prolongée tant qu'aucun retrait n'est permis.

## Validation des sources dans Azure uniquement

```sh
python3 -I -B -S networkpath/test_path.py -v
terraform -chdir=networkpath init -backend=false -input=false
terraform -chdir=networkpath validate -json
```

Utiliser le miroir Azure contrôlé existant pour Terraform 1.14.6, AzureRM 4.70.0 et AzAPI 2.5.0. Les régressions Python utilisent des structures synthétiques et une résolution DNS simulée. La validation Terraform est statique. Elle ne prouve ni disponibilité, quota, coût ni capacité de communication. Le Dockerfile est restreint au contexte `networkpath/`. Sa première étape joue les tests et l'image finale ne contient que la sonde en plus du socle Python épinglé. Une éventuelle construction autorisée devrait aboutir à `trg/private-check@sha256:…` dans le registre du banc. Aucun téléchargement de clé ou jeton n'est nécessaire à la validation.

## Pièces privées et enchaînement conditionnel

Le vérificateur fonctionne hors ligne avec le paquet JSON transmis sur l'entrée standard. Les fonctions `fixture()` et `observed()` de `test_path.py` illustrent les champs attendus. Les valeurs d'exemple sont artificielles et leur faux certificat ne permet aucune connexion. Les objets de revue sont encodés en JSON UTF-8 canonique, clés triées, séparateurs compacts, échappement ASCII et sans saut final, comme `verify.pack`. Le SHA-256 de `review` provient d'une autorité séparée. Le fichier privé pour Terraform contient cet objet seul et son empreinte exacte est passée dans `review_sha256`.

```sh
python3 -I -B -S networkpath/verify.py "$REVIEW_SHA256" < "$PRIVATE_BUNDLE"
```

1. **Avant réseau.** Le paquet contient `review`, `inventory`, `rbac`, `tariff`. La revue `trg.aks.path/1` lie les pièces par leurs empreintes, inclut l'avenant approuvé, la provenance de l'UID et de la CA, les décisions de périmètre et de coût et une validité maximale de 15 minutes. La phase `network` correspond à `launch_probe=false`. L'inventaire ARM doit montrer un seul sous-réseau pour les nœuds et aucune collision. Un plan de cette phase est limité aux huit objets de réseau et d'identité plus le repère Terraform de revue. Examiner tout remplacement, import, retrait ou changement du réseau des nœuds comme une anomalie bloquante.
2. **Avant sonde.** Une nouvelle revue `probe` exigerait un relevé ARM actualisé de toutes les liaisons et règles, l'UAI de destination, ses droits effectifs contrôlés, un arrêt externe du groupe ACI et une approbation par image immuable. Le plan pour `launch_probe=true` devrait ajouter exclusivement le groupe éphémère et mettre à jour le repère de revue. Aucun autre objet ne doit changer. Les deux revues sont distinctes et ne nécessitent aucune modification du module AKS. Le groupe est à exécution unique. La protection Terraform contre la destruction bloque sa réutilisation involontaire. La fin de son processus ne supprime pas sa ressource ARM.
3. **Après exécution autorisée.** Le paquet est enrichi de `after` et `receipt`. Le contrôle compare les deux inventaires, le consommateur unique du sous-réseau, le digest, l'identité, les paramètres, la terminaison sans redémarrage et le reçu du GET dans la fenêtre. La sonde arrête son processus après 30 s au plus, sous réserve du fonctionnement de l'environnement. Un délai de démarrage ACI ou une erreur du plan de contrôle exige la garde hors cluster. L'empreinte des preuves, le contrôle du véritable émetteur, l'exhaustivité des listes et la non-réutilisation des reçus relèvent du gestionnaire Azure indépendant.

Le statut 0 indique la cohérence des pièces fournies et conserve `change_permission=false`. Le statut 2 refuse les pièces incomplètes ou incohérentes. Le contrôle statique des règles ne constitue aucune preuve d'un rejet effectif de trafic réseau. Cette recette ne lance aucun scan d'hôtes tiers.
