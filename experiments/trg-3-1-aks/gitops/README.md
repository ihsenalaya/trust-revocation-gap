# Préparation Flux et activation de Green

## Contrat et limites

Deux flux indépendants, `controller` et `green`, réconcilient uniquement des ConfigMap de préparation. La première image désigne `trg/multitrust` et la seconde `trg/ingress-nginx/controller`. Leurs digests sont inscrits dans les deux `manifests/*/pin.yaml` et contrôlés par `render.py`. Le nom de registre ACR, le SHA approuvé et le nom du run sont des substitutions. Les identifiants privés et les reçus restent dans le périmètre Azure. Un nouveau digest exige une révision revue.

Le rapprochement de Green se déroule en deux étapes. Flux synchronise la version demandée puis l'orchestrateur privé vérifie et consomme le reçu pour activer le Deployment préparé. Seul l'orchestrateur peut changer le nombre de répliques. Il ne modifie aucun Service et ne bascule pas le trafic. Le Deployment reste à zéro en l'absence de reçu valide et d'autorisation courante. Une activation déjà envoyée peut avoir abouti même si la confirmation échoue. Suspendre alors les essais et rechercher les effets avant toute décision. Aucune reprise automatique n'est prévue.

Ce dossier fournit du code de préparation, de contrôle et des tests sur doubles. Il n'atteste aucune installation Flux, aucun passage d'admission Kubernetes ni aucun déploiement AKS. Le bootstrap, le choix des UID et la délivrance d'autorisations restent des opérations d'infrastructure séparées et protégées. Ne pas les lancer sur le poste, un cluster partagé ou une cible non identifiée.

## Préparation dans Azure

Flux libre en mode autonome utilise [la publication v2.10.2](https://github.com/fluxcd/flux2/releases/tag/v2.10.2), les images linux/amd64 de source-controller et kustomize-controller v1.10.3, figées par digest GHCR. Vérifier la [compatibilité de la version Kubernetes](https://fluxcd.io/flux/installation/) et un serveur prenant en charge [ValidatingAdmissionPolicy v1](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/). La validation locale à la CI requiert Python 3 standard. Le client de synchronisation requiert kubectl et une identité Azure distincte des contrôleurs Flux. Aucun jeton GitHub, clé de déploiement ou extension Azure payante n'est utilisé. Les charges AKS et réseau restent imputables.

```bash
python3 -I -B gitops/test_render.py -v
curl -fsSL --proto '=https' --proto-redir '=https' \
  https://github.com/fluxcd/flux2/releases/download/v2.10.2/install.yaml \
  --output "$PRIVATE/install.yaml"
python3 -I -B gitops/render.py bootstrap --release "$PRIVATE/install.yaml" \
  --channels controller,green "$PRIVATE/bootstrap"
python3 -I -B gitops/render.py pins --lock "$PRIVATE/lock.json" "$PRIVATE/pins"
```

Le rendu n'appelle aucune API et refuse les dossiers de sortie existants. `bootstrap` vérifie le SHA-256 de la publication puis extrait cinq CRD de source et celle de Kustomization. L'original complet ne doit pas être appliqué. Les contrôleurs observent leur seul namespace `trg-aks-flux`, sans cache de secrets ni accès général aux Deployments, sans rôle administrateur. Les CRD de source additionnelles sont nécessaires aux types observés par source-controller. Les contrôleurs sont isolés dans un namespace neuf, distinct de `trg-aks-system` et `trg31-bg`. Les deux derniers sont des prérequis, selon les canaux choisis. Prévoir accès API Kubernetes, DNS, lecture HTTPS du dépôt public, accès aux images et connectivité interne au service source-controller. Ne pas accepter les Kustomization ou GitRepository d'autres auteurs.

L'administrateur vérifie les identités Azure, le serveur, l'UID de kube-system, la version, les quotas, l'absence de ressources homonymes et la propriété exclusive avant toute création. Soumettre séparément au contrôle serveur les objets rendus et examiner refus et défauts de schéma. L'ordre est `00-crds.yaml` puis, une fois les CRD établies, `10-bootstrap.json`. Les ressources globales ne doivent ni remplacer une installation ni élever les droits d'autres flux. L'orchestrateur prépare également chaque Deployment à zéro, sous le label `trg31.io/gitops` valant le canal. Il extrait alors les références nécessaires au verrou selon la spécification ci-dessous.

Le rendu `pins` génère d'abord `20-proof.json`. La politique d'admission et sa liaison Deny doivent avoir été qualifiées et observées, sans avertissement de typage. La règle limite les écritures du compte délégué à la mise à jour de la ConfigMap précréée avec l'UID et les données attendus. Tester entre autres le refus d'une création implicite par apply et d'un UID différent. Ensuite seulement préparer `30-suspended.json`. Les GitRepository et Kustomization démarrent suspendues. L'approche suit la [délégation par compte de service](https://fluxcd.io/flux/components/kustomize/kustomizations/#role-based-access-control) et le [cloisonnement Flux](https://fluxcd.io/flux/installation/configuration/multitenancy/). Les comptes délégués n'obtiennent que get et patch sur une ConfigMap nommée par canal. Le pruning, la recréation forcée, les références croisées et les bases distantes sont désactivés.

Les dépôts sources en lecture HTTPS pointent sur `ihsenalaya/trust-revocation-gap`, branche `experiments/trg-3-1-aks`, à un SHA complet déjà revu contenant `experiments/trg-3-1-aks/gitops/manifests/<canal>`. La révision doit exister au préalable. Le script ne crée ni branche ni commit. [Flux GitRepository](https://fluxcd.io/flux/components/source/gitrepositories/#commit) indique que la combinaison branche et commit récupère l'historique de cette branche. Le filtre ignore réduit l'artefact demandé aux manifestes de la cible après récupération. Il ne réduit pas le clone initial. Si cette récupération transitoire dans Azure est interdite ou si l'historique excède le budget, maintenir la suspension. Un SHA approuvé identifie le contenu et ne certifie pas l'auteur du commit.

## Verrou, délégation et mesure

Tous les JSON de contrôle sont privés et reçus par un canal authentifié séparé, jamais depuis les fichiers à réconcilier. Les octets de référence pour une empreinte d'objet sont `json.dumps(obj,ensure_ascii=True,separators=(",",":"),sort_keys=True,allow_nan=False).encode()`. Utiliser des UUID canoniques minuscules. Le verrou contient exactement les champs suivants.

| Clé | Valeur |
|---|---|
| version, server, context | entier 1, HTTPS AKS vérifié, contexte dédié dans une configuration kubectl privée immuable |
| namespaces | dictionnaire nom vers UID de kube-system, trg-aks-flux, trg-aks-system et, pour Green, trg31-bg |
| revision, registry, run | 40 hexadécimaux minuscules, hôte ACR sans schéma, nom de run |
| targets | sous-ensemble non vide des canaux controller et green |

Par canal prévoir `digest` sans préfixe, `configUID` de la ConfigMap trg-pin du canal, `deploymentUID` et `specSHA256` de la spec lue sur le Deployment préparé, valeurs par défaut comprises. Contrôler sa légitimité indépendamment du calcul d'empreinte. Pour controller, ajouter `planUID` et `planSHA256`, ce dernier sur les octets UTF-8 exacts du champ `plan.json` de la ConfigMap immuable `trg-multitrust-plan`. Le conteneur controller du Deployment trg-controller, SA trg-controller, stratégie Recreate, dans trg-aks-system, monte cette clé par le volume plan en lecture seule sur `/etc/trg` et fixe `TRG31_PLAN=/etc/trg/plan.json`. En green, le Deployment et le SA portent le nom green dans trg31-bg, avec un conteneur controller. Le digest préparé doit déjà correspondre à la version Git.

Une autorisation comporte exactement `version=1`, `channel`, `block`, `action`, `phase`, `lockSHA256`, `nonce`, `issued`, `until`, `sourceUID`, `syncUID`, `policyUID`, `bindingUID` et `receiptSHA256`. Les quatre UID sont ceux du GitRepository, de la Kustomization, de la politique de validation et de sa liaison. Durée maximale de 240 s, en secondes Unix entières, nonce UUID unique. Pour sync en phase between, receiptSHA256 est null. Pour deploy il reprend l'empreinte du reçu sync du bloc. La phase event-green n'autorise que le deploy du canal green, à l'événement prévu par l'orchestrateur. Le contrôle de fenêtre repose sur une horloge qualifiée, le permis privé et le verrou externe. Ce fichier n'est pas une signature. Protéger les permissions, sérialiser les appels et conserver un même répertoire privé de nonces par campagne.

```bash
python3 -I -B gitops/window.py sync --lock "$LOCK" --permit "$SYNC" --out "$PRIVATE/receipts"
python3 -I -B gitops/window.py check --lock "$LOCK" --receipt "$RECEIPT"
python3 -I -B gitops/window.py deploy --lock "$LOCK" --receipt "$RECEIPT" \
  --permit "$DEPLOY" --out "$PRIVATE/receipts"
```

Le chemin du reçu de synchronisation est `receipts/<nonce-sync>.json`. L'état started est écrit avant l'opération. Aucun retour défavorable ne doit être effacé. Au début et à la fin de chaque bloc, vérifier en lecture seule via check **chaque** canal du périmètre. La génération active Ready et le nonce de réconciliation doivent précéder la suspension. La révision de source, les révisions tentée et appliquée, les versions de ressources et l'inventaire doivent correspondre. Tout changement casse le reçu. Les autorisations de l'orchestrateur doivent être limitées aux lectures requises et aux patchs des objets Flux et Deployments nommés. Le client vérifie les identités et inclut des préconditions UID et resourceVersion. Il ne fournit pas de transaction distribuée atomique.

En cas d'erreur, `sync` tente de suspendre la Kustomization puis la source. Une panne API, un arrêt brutal ou une divergence peuvent empêcher cette fermeture. Inspecter alors les deux objets en lecture seule et interdire toute fenêtre avant rétablissement vérifié. Le constat de rollout repose sur le status Deployment, sans démontrer le service de bout en bout, le digest effectif du processus ou une bascule. Ces preuves doivent venir des témoins indépendants de l'orchestrateur.
