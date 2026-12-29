# Port Azure du contrôleur Blue-Green

## Provenance et construction

Chaque construction utilise un sous-ensemble vérifié des [sources expérimentales du parent 19d3b7b](https://github.com/ihsenalaya/trust-revocation-gap/tree/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ingressnightmare-blue-green). Les entrées sélectionnées sont énumérées dans `inputs.sha256`. Le profil contrôle vérifie aussi les neuf entrées du manifeste `control/base.sha256` du parent. Le téléchargement dans Azure n'utilise aucune archive globale. Le contexte du constructeur est limité à `experiments/trg-3-1-aks/bgimage`, avec une seconde sélection dans `.dockerignore`. Aucun manuscrit ou journal d'expérience n'est une entrée de la recette. L'outil de récupération Git de l'infrastructure peut néanmoins rapatrier le dépôt avant sa sélection du sous-dossier. Si le transit du dépôt lui-même est interdit, soumettre le seul dossier de sources vérifié depuis Azure.

Le paramètre `RECIPE_COMMIT` désigne la révision Git de cette recette publiée. Le parent expérimental utilisé par `fetch.py` est indépendant et fixe. Chaque invocation de `acr.sh` correspond à une tâche distincte [az acr build](https://learn.microsoft.com/en-us/cli/azure/acr#az-acr-build), avec délai demandé de 600 s et aucun rapatriement de journaux. Vérifier la marge de coût et ne soumettre que les composants nécessaires. Lancer uniquement depuis l'environnement autorisé.

```bash
bash bgimage/acr.sh "$ACR" "$RECIPE_COMMIT" control
bash bgimage/acr.sh "$ACR" "$RECIPE_COMMIT" gate
bash bgimage/acr.sh "$ACR" "$RECIPE_COMMIT" bench
bash bgimage/acr.sh "$ACR" "$RECIPE_COMMIT" agent
```

| Fichier et cible | Dépôt ACR | Contenu et vérifications prévues |
|---|---|---|
| Dockerfile, control | trg/bg-control | /trg-bg, publication des décisions et webhook, tests de règle, refus d'admission, erreurs 409, 429 et 503, reprise et comparaison des gabarits Go et Python |
| Dockerfile, gate | trg/bg-gate | /trg-bg, variante dédiée n'acceptant que la sous-commande gate, compilation du même arbre avec un paramètre de lien distinct |
| bench.Dockerfile, bench | trg/bg-bench | /usr/bin/python3 -I -B -S /opt/bg/traffic/serve.py, Pod proxy ou backend, tests des schémas applicatifs et de l'ordre des commandes hors réseau |
| agent.Dockerfile, agent | trg/bg-agent | /trg-agent, objets trg31.o et trg31r.o, aides simulées en C, inspection ELF et tests Go de chaque variante, double compilation |

Les plateformes sont restreintes à Linux amd64. Les images de construction sont épinglées au manifeste de [Go 1.27.5 bookworm](https://hub.docker.com/v2/repositories/library/golang/tags/1.27.5-bookworm) et de [Python 3.11 slim bookworm](https://github.com/docker-library/repo-info/blob/master/repos/python/remote/3.11-slim-bookworm.md). L'étage de l'agent extrait Clang et LLVM Debian 15.0.6-4+b1 sans installer de paquets sur l'hôte. Les paquets de support absents de l'image de base relèvent de l'index Debian signé courant. Conserver leurs sommes. Le contrôle utilise les dépendances Go du parent et ajoute dans la seule copie le module json-patch v4 déjà dans go.sum pour le client factice.

L'environnement de compilation a besoin de GitHub public, Docker Hub, du proxy Go et de son service de sommes ainsi que, pour le profil agent, du miroir Debian. Aucun accès à AKS, identifiant du banc ou clé privée d'expérience n'est nécessaire. Documenter les identifiants de tâche et digests de plateforme effectivement produits. La comparaison de deux compilations dans une tâche ne prouve pas la reproductibilité entre exécutions ultérieures.

## Adaptation et rendu hors cluster

Le patch `overlay.py` s'applique dans un répertoire neuf et vérifie la présence exacte des points de remplacement. L'arbre parent reste inchangé. Le registre est fourni sous forme du seul FQDN ACR en minuscules via `TRG_BG_REGISTRY` lors du rendu, puis transmis aux contrôleurs et à l'agent. Le même réglage est nécessaire pour l'autorité de signature opérée séparément. Les deux seules versions du scénario sont contrôlées par les digests de plateforme d'origine.

| Rôle | Version | Manifeste linux/amd64 exigé dans trg/ingress-nginx/controller |
|---|---|---|
| Blue | v1.12.0 | `sha256:14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb` |
| Green | v1.12.1 | `sha256:5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180` |

L'orchestrateur doit vérifier séparément la disponibilité des six manifestes de plateforme, les signatures OCI du périmètre et les identités runtime. Les noms de version, digests d'index multiarchitecture et identifiants de configuration ne peuvent se substituer aux digests attendus. La signature de l'avis interne ne vérifie pas l'origine OCI.

```bash
python3 -I -B -S bgimage/fetch.py control "$PARENT_DIR"
python3 -I -B -S bgimage/overlay.py "$PARENT_DIR" "$WORK_DIR"
export TRG_BG_REGISTRY="$ACR_LOGIN_SERVER"
python3 -I -B -S "$WORK_DIR/deploy/render.py" "$CONFIG" > "$REVIEW"
```

Les répertoires parent et travail doivent être neufs et distincts. La configuration JSON privée reprend `run`, `arm` R ou E, la clé publique `key` et les trois autorités publiques de test distinctes `blue_ca`, `green_ca` et `guard_ca` en base64. Les six champs `blue`, `green`, `control`, `gate`, `agent` et `bench` contiennent les références ACR complètes par digest. Toute collision entre rôles est refusée. Le contrôle et son init ont des images distinctes. Les gabarits de conteneur utilisent `IfNotPresent`. Les gardes Go recoupent la politique d'extraction, les noms et les références. Green porte le label `trg31.io/gitops=green` pour la vérification séparée de la cible. Les quatre Deployments métier sont initialement à zéro.

Il s'agit d'un rendu pour revue. **Ne pas appliquer en bloc.** Les contrôleurs et le DaemonSet sont des composants actifs. La source historique suppose un cluster jetable isolé, sans autres réconciliateurs, dans les namespaces dédiés trg31-bg et trg31-bg-system. Les droits de lecture du contrôleur ingress concernent notamment des Secrets de son namespace et des objets de découverte globaux. Les secrets, autorités, autorisations, protections réseau, garde d'admission, attachement avant démarrage, identité des UID et digest runtime nécessitent chacun une qualification indépendante. Le composant agent exige explicitement l'identité root et les prérequis noyau que l'image ne confère pas. Les échecs de qualification interdisent l'activation du bras concerné.

## Niveau de preuve

La tâche control reprend le déroulé et les assertions du test de décision du parent, en remplaçant le serveur envtest par un client Kubernetes en mémoire avec attribution d'UID, génération et type de Service, et le serveur HTTPS par un enregistreur HTTP en mémoire. Les tests de rendu génèrent des CA éphémères de test avec OpenSSL dans le constructeur. Ils recoupent les quatre Pods attendus avec la garde Go pour les deux bras. Ces essais ne mesurent ni le serveur API réel, ni son admission TLS, ni le datapath, ni la persistance des connexions. Les routes du banc restent celles de l'application de laboratoire. Aucune charge d'exploitation, génération d'avis réel, signature de production, installation ou commande de bascule n'est incluse.

Les étapes de préparation GitOps, de qualification du webhook, de commande du répartiteur et de vérification du trafic sont externes. Le rôle d'un avis de retrait reste distinct de l'attestation de provenance. La réussite d'une construction fournit une preuve logicielle et ne renseigne pas sur les latences, l'isolement ou la disponibilité des services en fonctionnement.
