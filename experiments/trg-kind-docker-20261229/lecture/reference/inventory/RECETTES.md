# Inventaire du lab et recettes

## Environnement constaté

Ubuntu 22.04 sous WSL2 et Docker Desktop. Le noyau est 6.6.87.2-microsoft-standard-WSL2, kind v0.31.0 compilé avec Go 1.25.5, Docker 29.6.1, kubectl v1.36.1. Le moteur Docker signale 12 processeurs logiques. La référence attend Kubernetes v1.35.0 et containerd 2.2.0. Ces deux versions serveur doivent encore être mesurées sur la nouvelle cible. Les [contrôles kindnet](launch-kindnet.json) et [P2](launch-p2.json) séparent les versions locales confirmées de ces attentes.

L’image de nœud locale `kindest/node:v1.35.0` correspond au digest `sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661`. Un contrôle et deux workers par cible. `trg-suite-3b4e2d1` conserve kindnet et `trg-cilium-3b4e2d1` désactive le CNI par défaut à la création. Cilium 1.20.6 avec Hubble intégré est un choix de la reprise, P2 n’ayant aucune référence installée. Les détails d’image et de configuration sont dans [P2](../checks/P2.md).

C est le seul volume utilisateur inscriptible détecté. Le stockage des deux distributions et des données Docker dépend de C. Le disque Docker mesure 40 209 743 872 octets et le disque Ubuntu 117 376 548 864 octets au relevé. L’image de nœud déjà disponible représente environ 379 Mio au relevé. Le fichier OCI des variantes occupe 2 437 120 octets. L’ancienne copie pseudonymisée et son rejeu occupent environ 164 Mio. Le plan de capacité retient 1 200 Mio incompressibles, 1 100 Mio pour l’état mutable des trois nœuds, 400 Mio pour les nouvelles observations et journaux, 350 Mio pour compression et rejeu et 1 046 Mio pour les variations de l’hôte et la sauvegarde. Ces estimations totalisent 4 096 Mio. P2 ajoute 8 192 Mio pour les images, leur décompression et les journaux réseau sur les nœuds. Les montants restent des marges d’ingénierie à contrôler en cours de campagne.

## Source et opérateur

Le [relevé de compilation](build.json) compare les exécutables privés à ceux de cette copie. L’exécutable de décembre du contrôleur et la nouvelle compilation ont des SHA-256 différents. Il en va de même pour la sonde P1/P4. Aucun rapprochement binaire avec une image plus ancienne n’est supposé. L’identité de la source Python est contrôlée par ses octets. Elle utilise l’implémentation TRG de `scripts/phase10/evidence_source.py` sans modification du fichier de base. La surcouche conserve les accès et les identifiants de mesure.

Pour refaire une compilation dans une autre copie de travail, utiliser Go 1.27.5, le cache Go local validé, Python 3.12.16 et cryptography 48.0.1. Le script de préparation régénère les chemins absolus du fichier de recouvrement local. Les exécutables gelés sont à préserver.

```bash
cd continuation
export PATH="/snap/bin:$PATH" GOPROXY=off GOMAXPROCS=2
python3 -B tools/observe.py
(cd work/operator && go build -p=2 -mod=readonly -ldflags="-s -w" -overlay="$PWD/../../tools/overlay.json" -o ../../tools/trg ./cmd)
CGO_ENABLED=0 go build -o tools/p14-agent src/p14_agent.go
sha256sum tools/trg tools/p14-agent work/scripts/phase10/evidence_source.py
(cd work/operator && go test -p=1 -vet=off -mod=readonly -overlay="$PWD/../../tools/overlay.json" ./internal/trgtrace ./internal/collector ./internal/scheduling ./internal/trust ./internal/policy)
python3 -B work/scripts/phase10/test_evidence_source.py
```

Le contrôleur utilise le cache borné au namespace d’essai, sans élection de leader. La concurrence passe par `--max-concurrent-reconciles`, à 1, 2, 4 ou 8 pour P3 et à 1 ailleurs. L’authentification temporaire du contrôleur est en mémoire. Le transport filtre la méthode, le chemin sans paramètres, le code et les temps. La réconciliation lie décision, demande, réponse, UID, version, état et action. Un conflit HTTP 409 conserve sa propre trace. Les PUT ambigus laissent les bornes par GET. Le compteur est entouré de deux observations monotones et lié au GET via un identifiant. Le journal de coût mesure le gestionnaire et la source intégrée, séparément des coûts propres aux sondes et aux nœuds. Son effet n’a pas encore été mesuré en situation réelle. Ces modifications d’observation justifient une strate dédiée.

Les entrées de [l’avenant](../plans/amendment-2.0.json) et les 133 entrées instrumentales figurent dans [le protocole JSON](../protocol.yaml). Le [diff de continuation](../diff/continuation.patch) porte sur les scripts, manifestes, Go d’observation et tests depuis le sous-arbre audité. Le [diff opérateur](../diff/operator.patch) s’applique depuis le dossier `operator` au parent 796b068. Les politiques et le fichier `internal/enforcement/actions.go` restent identiques. Les fichiers d’origine et les recouvrements sont présents dans la livraison privée.

## OCI

Le fichier `runtime/images.oci.tar` dans le dossier complet est une copie de l’archive autorisée dont le SHA-256 est `5ea7f24e0e67287a961f99007994dfc70456e0d97a957df31f733010d1fae7f6`. Le [contrôle OCI](../checks/OCI.md) décrit la chaîne complète et les 80 liaisons par ancien worker. L’index BusyBox, le manifeste Linux amd64, la configuration, les octets de couche et le contenu décompressé ont été vérifiés. Les autres plateformes ne font pas partie de cette vérification.

Depuis la racine privée, pour une nouvelle lecture indépendante, utiliser `python3 -B tools/oci.py --archive runtime/images.oci.tar --out verification-oci` avec un dossier de destination neuf. Cette vérification utilise les données Docker déjà locales. À la création kindnet, le gestionnaire exige 81 liaisons par worker, BusyBox et les 80 variantes. Une divergence dans le CRI interdit le passage en mesure. Les anciens reçus ne prouvent pas cette étape sur les futurs workers.
