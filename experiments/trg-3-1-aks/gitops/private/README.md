# Inventaire privé des deux nœuds AKS

Le Job lit l'API interne de Kubernetes, observe les deux nœuds et sept objets nommés de `kube-system`. Il ne passe ni par AKS Run Command ni par une identité Azure. La sortie ne délivre aucun droit de poursuivre une expérience. Le code de rendu et de relecture fonctionne hors ligne dans Azure. Ce dossier ne déploie rien et ne fournit aucun identifiant d'accès.

## Tests de source dans ACR

Contexte Linux amd64 limité à `experiments/trg-3-1-aks/gitops/private` au commit approuvé. Le `Dockerfile` part de l'image Python Azure Linux du verrou. Il ne fait aucune installation. La commande de test est

```bash
python3 -I -B -S test_private.py -v
```

Les 15 scénarios emploient des fixtures synthétiques. Le test du transport remplace la lecture du jeton et le client HTTPS par des doubles. Les tests ne prouvent ni l'exécution sur un nœud ni l'accessibilité de l'API, l'application de la NetworkPolicy ou l'état des composants.

## Préparation préalable, hors fenêtre de mesure

L'orchestrateur privé doit avoir identifié à partir de la gestion Azure le seul AKS `aks-trg31-19d3b7b` du groupe `rg-trg31aks-19d3b7b-261229`, le groupe de nœuds, le serveur privé, l'autorité TLS et le budget autorisé. L'UID ARM est lié à la configuration par son empreinte. Le Job ne peut pas vérifier l'UID ARM lui-même. L'absence de canal approuvé vers le cluster ou l'absence de la CA de référence bloque le rendu opérationnel. L'inventaire ne résout pas ce problème de bootstrap.

Produire les octets exacts de `config.json` dans le stockage privé Azure, sans secret. La forme attendue par `audit.validate` est la suivante.

| Champ | Valeur |
|---|---|
| `schema`, `campaign` | `trg.aks.private/1`, `trg31aks-19d3b7b-261229` |
| `revision`, `session` | SHA Git de la source autorisée à 40 caractères, identifiant frais à 20 chiffres hexadécimaux minuscules, jamais rejoué |
| `opens_ns`, `expires_ns` | Entiers UTC, fenêtre de 90 à 900 s validée par l'orchestrateur |
| `api_private` | Adresse IPv4 de destination privée autorisée après traduction du service, dans le sous-réseau des nœuds |
| `code_sha256` | SHA-256 des octets de `audit.py` dans la révision relue, sans normaliser les fins de ligne |
| `ca_sha256` | SHA-256 exact du PEM attendu dans `kube-root-ca.crt/ca.crt`, vérifié par une source indépendante |
| `cluster_uid_sha256` | SHA-256 de l'UID de la ressource AKS en minuscules |
| `node_scope_sha256` | SHA-256 de la chaîne UTF-8 `abonnement/groupe-de-nœuds` en minuscules, sans barre initiale ou finale |
| `system_uid_sha256`, `namespace_uid_sha256` | Empreintes des UID respectifs de `kube-system` et de `trg-aks-system`. Les deux valeurs peuvent être nulles uniquement pour l'inventaire de découverte. |

Rendu à partir des octets relus et de l'empreinte obtenue indépendamment, vers un dossier inexistant.

```bash
python3 -I -B -S manifest.py --code-sha256
TRG_PRIVATE_RENDER=1 python3 -I -B -S manifest.py "$CONFIG" "$CONFIG_SHA256" "$DEST"
```

Le rendu sépare deux étapes.

1. `prepare.json` reste hors du canal de réconciliation. Seule l'autorité de préparation, après accord, peut créer les sept objets neufs. Refuser toute collision de nom, toute autorisation supplémentaire et tout autre Pod employant ce compte. Contrôler les UID, permissions effectives, contenus immuables et la prise en compte des règles de réseau avant d'autoriser le Job.
2. Seuls `job.json` et `kustomization.yaml` forment la livraison privée optionnelle du Job. L'épingler à une révision d'artefact distincte et vérifier les octets du rendu. Aucun droit du canal controller ou green n'est élargi. Leur rôle limité aux ConfigMap ne peut appliquer un Job. Un canal indépendant exige une validation restrictive du Job exact à l'admission avant toute autorisation de création. Le droit RBAC de création ne se borne pas par `resourceNames`. Ne pas donner ce droit globalement aux synchronisateurs. Ne jamais réconcilier `prepare.json` avec eux. Le présent rendu n'installe ni Flux ni ce canal.

Le canal doit rester suspendu hors de l'opération et pendant les mesures. Pas de nettoyage automatique, remplacement, relance ni reprise d'une session. Un résultat déjà accepté doit aussi être refusé par le registre externe des sessions consommées. Le rendu crée un Job unique avec une échéance de 90 s, zéro réessai, une seule complétion et aucun TTL de suppression. Les doubles créations éventuelles par Kubernetes restent un motif de refus. Tout compte de ServiceAccount et tout rôle laissés en place restent une surface résiduelle à surveiller. Interdire leur réemploi.

## Portée et limites de l'observation

Le compte dédié est dans `trg-aks-system`. Jeton Kubernetes lié au Pod, durée demandée de 600 s, CA projetée et montage par défaut désactivé. Aucun accès à des Secrets, journaux, sockets, hôtes, kubeconfig, Azure ou ConfigMap par l'API. Le kubelet projette le code immuable et la CA. L'image de base par digest exécute les octets du code seulement après contrôle de leur empreinte. Le Pod s'exécute sans privilèges, avec racine en lecture seule et seccomp RuntimeDefault.

La NetworkPolicy ferme les entrées et désigne seulement TCP 443 vers le service API et son adresse privée. Les règles Kubernetes sont additives. Vérifier les autres politiques, l'ordre de traduction des adresses et les effets spécifiques du CNI avant utilisation. Le programme appelle exclusivement l'adresse IP de service attendue, sans DNS, proxy, redirection ou nouvelle destination. La CA et la vérification TLS du nom IP sont obligatoires. En cas d'échec, la sonde s'arrête.

Chaque passe effectue onze GET, deux passes au plus, sans réessai.

| Lecture | Projection et borne |
|---|---|
| Deux namespaces nommés | UID sous SHA-256 et état Active. Le mode de découverte ne vaut jamais confirmation. |
| `/version` | Version déclarée du serveur, cible v1.35.10. |
| `nodes?limit=3` | Le seul droit de liste sert à vérifier l'effectif. Deux nœuds uniques sont requis, toute pagination est refusée. Ce droit donne accès à l'ensemble des nœuds. |
| Deux DaemonSets | `cilium`, `cilium-envoy` |
| Trois Deployments | `cilium-operator`, `hubble-relay`, `hubble-ui` |
| Deux Services | `hubble-peer`, `hubble-relay` |

L'inventaire vérifie le groupe VMSS, le pool system, le SKU, Linux amd64 et les identités distinctes. Les SHA des champs UID, providerID, systemUUID, machineID et bootID utilisent les octets UTF-8 bruts comme dans `nodecheck`. Le changement de boot à UID constant est explicite. Les lectures contiennent les versions kubelet, noyau, conteneur et Ubuntu, le cordon, Ready, les pressions déclarées et NetworkUnavailable si présent. Le seuil local de 600 s sur le dernier heartbeat de Ready avec tolérance future de 5 s est une règle de prudence pour le statut déclaré. Aucune mesure PSI, vérification BTF, disponibilité réelle des capacités ni preuve de synchronisation des horloges n'en découle. Les quantités CPU, mémoire, stockage éphémère et Pods sont les capacités et valeurs allouables déclarées. Elles n'indiquent pas la marge libre pour les essais.

Les sept consultations sont nominatives. Les réponses 404 signifient seulement que le nom interrogé n'a pas été trouvé. Les 403 sont séparées et rendent le rapprochement incomplet. Les autres erreurs API interrompent la collecte. Une génération déployée et les compteurs d'état du DaemonSet Cilium ne démontrent ni la réalisation du datapath ni le rejet de paquets. Les versions extraites des tags d'images sont déclaratives, jamais une identification du binaire en cours. Les champs privés des modèles de Pods ne sont pas publiés. Le statut de visibilité Hubble reste `unmeasured`, y compris si toutes les ressources existent. Les événements réels demandent un essai séparé.

## Récupération et vérification indépendantes

Le lecteur déjà autorisé doit relever un Job terminal et une PodList complète de cette session via le plan privé. Les UID du Job et du Pod doivent provenir du suivi d'exécution indépendant. La PodList doit contenir l'unique Pod du Job, sans pagination. Ne transmettre ni kubeconfig ni jeton à ce programme. Conserver ces pièces brutes exclusivement dans Azure. Aucun droit de lecture des journaux n'est nécessaire pour lire le message de terminaison.

```bash
python3 -I -B -S replay.py "$CONFIG" "$CONFIG_SHA256" "$JOB_JSON" "$PODLIST_JSON" \
  "$JOB_UID_SHA256" "$POD_UID_SHA256"
```

Un septième argument facultatif fournit les octets stdout, sans préfixes ou horodatages. La ligne stdout ajoute exactement un LF au message de terminaison. Le lecteur exige alors leur identité. L'enveloppe `TRGRO1` contient du JSON canonique compressé avec zlib, encodé en base64url et muni de son SHA-256. La limite appliquée est de 4096 octets pour le message complet. Si le rapport dépasse cette borne, un reçu de refus réduit le remplace. Une troncature, un flux compressé concaténé, un contenu décompressé au-delà de 24 Kio, une clé dupliquée ou une dérive du manifeste contrôlé provoquent le refus. L'empreinte détecte des écarts. Elle n'authentifie pas le producteur. Les deux canaux portent la même observation.

Le lecteur vérifie l'appartenance, les identités, le conteneur, les montages, les durées, le nombre de lectures et les états de chaque passe. Les champs de statut des deux relevés doivent coïncider hors heartbeat. Il faut relire les identités d'objets de préparation et le digest réellement exécuté par une voie indépendante. Pour chaque lot, vérifier aussi la fraîcheur externe des pièces, leur ancrage et leur double archivage. Les 22 lectures ne forment pas un instantané transactionnel. Le programme ne peut exclure une dérive suivie d'un retour à l'identique entre les lectures.

Un code 0 du **Job** signifie que le rapport est complet. Le **lecteur** renvoie 0 si le rapprochement restreint est cohérent, 3 pour un rapport lisible de découverte ou défavorable, 1 pour un refus de preuve. `workload_authorized` reste toujours faux. Ce contrôle ne remplace ni l'inventaire de ressources étrangères, ni les vérifications CSI, réseau, horloges, coûts et sauvegardes, ni la garde d'arrêt.
