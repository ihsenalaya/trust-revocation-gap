# Image de l'agent TRG 3.1 et collecteur de compteurs

## Construction autorisée dans Azure

Le seul contexte de la tâche est `agentimage/`. Les treize fichiers de l'agent d'origine sont récupérés dans la tâche depuis [le parent exact](https://github.com/ihsenalaya/trust-revocation-gap/tree/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ebpf-enforcement/lecture/agent). Le fichier `agent.sha256` en reprend les lignes du manifeste de référence pour les entrées de compilation. Aucun clone complet ni manuscrit. La base amd64 est figée par le digest du manifeste [Go 1.27.5 bookworm](https://hub.docker.com/v2/repositories/library/golang/tags/1.27.5-bookworm).

```bash
bash agentimage/acr.sh "$ACR"
```

La commande demande une seule [tâche ACR](https://learn.microsoft.com/en-us/cli/azure/acr#az-acr-build) asynchrone sous Linux amd64, durée maximale demandée de 600 s. Elle ne télécharge aucun résultat. La tâche nécessite l'accès au registre public de la base, à raw.githubusercontent.com, au miroir Debian HTTPS, au proxy Go avec son stockage et au service de sommes Go. Vérifier les autorisations et le budget indépendamment. Le résultat doit être identifié dans Azure par le digest d'image publié.

Le constructeur récupère le compilateur [clang-15 Debian](https://packages.debian.org/bookworm/amd64/clang-15/download) et LLVM 15.0.6-4+b1 par l'index signé de Bookworm. Il extrait localement dans son étage de construction les bibliothèques nécessaires sans installation de paquets. Les versions des dépendances de support peuvent changer avec l'index. Le journal de tâche doit conserver leurs empreintes, celles de la recette et des binaires. Le script du parent effectue les tests C avec doubles des aides noyau, les tests Go avec inspection ELF puis la compilation. Le constructeur répète l'opération et compare le démon et l'objet octet par octet. Il exige ensuite un passage détaillé des onze tests de l'agent et quatre du collecteur, ainsi que go vet. Les contrôles vérifient les sources et la répétabilité à l'intérieur de cette construction. Ils ne chargent rien dans le noyau et ne prouvent aucun filtrage réel.

## Deux exécutables séparés

L'image scratch contient `/trg-agent` et `/trg31.o` lisibles par root, et `/trg-collect` exécutable par un utilisateur non privilégié. L'utilisateur d'image par défaut est 10001. L'agent d'origine exige une autorisation distincte, l'identité root et les prérequis détaillés dans [sa notice](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ebpf-enforcement/lecture/agent/README.md). Ce contexte ne contient aucun déploiement, droit Kubernetes ni script de chargement eBPF. L'agent cible un seul artefact. Une image compilée ne qualifie ni la couverture multi-artefacts, ni l'accès à bpffs, ni les aides du noyau AKS, ni la survie à un redémarrage.

La voie de collecte proposée est un conteneur compagnon dans le même Pod, commande exacte `["/trg-collect"]`, sans argument. Le compte du compagnon ne doit avoir accès à aucun volume monté, BPFFS, jeton, droit d'élévation ni capacité noyau. Configurer le Pod sans montage automatique de jeton et projeter explicitement les identifiants nécessaires au seul conteneur agent. Ne pas partager les processus ou le réseau de l'hôte. Restreindre l'accès au port 9090. L'endpoint de l'agent écoute sans authentification. Une seconde cible d'image `collector` optionnelle ne contient que le collecteur. Elle implique une construction distincte.

Extrait de conteneur à compléter avec le digest de l'image produite par la tâche, uniquement après qualification. Les demandes et limites sont des points de départ à mesurer.

```yaml
name: counters
image: <registre>.azurecr.io/trg/agent@sha256:<digest>
command: ["/trg-collect"]
env:
  - {name: GOMAXPROCS, value: "1"}
  - {name: GOMEMLIMIT, value: "16MiB"}
resources:
  requests: {cpu: 5m, memory: 12Mi}
  limits: {cpu: 50m, memory: 32Mi}
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: ["ALL"]}
  seccompProfile: {type: RuntimeDefault}
```

## Sémantique du journal

Le collecteur effectue une lecture HTTP sur `http://127.0.0.1:9090/metrics`, une fois par seconde, sans redirection ni proxy. Il n'ouvre aucun serveur. Une seule requête peut être en cours, délai maximal 600 ms, en-têtes limités à 4 Kio et corps à 8 Kio. Les tailles de lecture sont bornées et les états antérieurs se limitent au dernier relevé valide. Une limite mémoire effective nécessite le contrôle du conteneur. Le collecteur refuse un schéma ambigu, tronqué, hors limites ou enrichi sans mise à jour des contrôles.

Les lignes JSONL de sortie portent une session aléatoire. Le marqueur start indique l'origine CLOCK_MONOTONIC et la période. Chaque sample contient un numéro de créneau croissant, l'échéance, le début et la fin monotones, UTC encadré par deux lectures monotones au départ, les créneaux sautés et le statut. Les douze séries restent des chaînes décimales afin de préserver les entiers de 64 bits. Une baisse visible de compteur marque counter_decrease. Un scrape manqué produit un statut d'erreur et values nul, jamais un zéro fabriqué. Un arrêt normal fournit stop avec les totaux de pertes de créneaux, d'échecs et de baisses. L'absence de fin, les trous du journal et les ruptures de session invalident toute conclusion de continuité. Traiter séparément les valeurs up nulles et les remises à zéro. Un redémarrage sans baisse de compteur observable peut rester indétecté par ce seul canal.

Ces métriques sont agrégées par processus depuis le premier relevé des parents de cgroups. Aucun instant individuel de refus n'est déduit des agrégats. Les preuves individuelles nécessitent le journal propre de l'agent et des témoins indépendants. Cette voie utilisateur ne permet aucune inspection de map ni mesure autonome d'un agent arrêté.
