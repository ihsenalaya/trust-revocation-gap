# HTTP05 · sélectivité de la sonde de santé

L'expérience HTTP04 embarquait le programme de la feuille 3.1 dans les deux bras. Cette édition repart du même rendu HTTP04 et remplace l'objet ELF dans la cible et dans son qualificateur. Le démon de production et le montage des essais TCP restent hors de ce périmètre.

Dans la feuille privée à un seul processus, la sonde de santé de la cible réserve son port TCP local avant de se connecter. Une seule entrée en lecture seule côté BPF associe ce port à une échéance CLOCK_BOOTTIME de 180 ms au maximum. Le client retire l'entrée à la fermeture ou sur erreur. Les deux hooks exigent le cgroup courant, une génération non nulle, les deux adresses 127.0.0.1, le port réservé et le port 8080. Les deux sens sont requis pour SYN, réponses et données. L'exception rejette les fragments, les en-têtes IPv4 avec options, IPv6 et UDP. Le chemin des décisions signées, les contrôles d'identité et la durée du bail réseau restent inchangés.

Le filtre contrôle un flux. Le processus de confiance impose le GET de santé et vérifie l'UID retourné. Il reste maître des maps. Ces contrôles ne permettent pas de conclure à l'absence de tout canal caché ou à une résistance face à la compromission du processus de confiance.

## Construction

Depuis ce dossier, sous Linux, choisir un dossier neuf sur disque privé. Les commandes suivantes produisent les deux contextes de construction. Le premier réutilise la recette de compilateur Bookworm de la campagne AKS 3.1 et vérifie les cas natifs avant de compiler le programme. Seul l'objet compilé est repris dans la construction HTTP. Les entrées de registre sont des digests de manifestes, sans les identifiants de connexion.

```bash
set -eu
umask 077
D=$(mktemp -d)/build
python3 -IB build.py sources "$D"
python3 -IB build.py acr "$D"
az acr build -r "$ACR" -t "trg/leaf:$TAG" "$D/check"
# CHECKER vaut sha256 suivi de deux-points et du digest du manifeste.
# ELF vaut le SHA-256 de trg31.o dans le journal de construction, sans préfixe.
az acr build -r "$ACR" -t "trg/nv32-http:$TAG" --build-arg REGISTRY="$REGISTRY" \
    --build-arg CHECKER="$CHECKER" --build-arg ELF="$ELF" "$D/http"
# Vérifier le même ELF dans les deux journaux puis relever le manifeste HTTP.
python3 -IB build.py edition "$D" --checker "$CHECKER" --http "$HTTP" --elf "$ELF"
```

Si le compilateur est disponible localement, remplacer l'étape `acr` par `CLANG=clang-15 sh compile.sh "$D"` et `python3 -IB build.py contexts "$D"`. Les deux constructions utilisent alors le même ELF local, sans argument de construction supplémentaire. Omettre `--elf` dans la dernière commande.

## Qualification et lecture

Utiliser le nouveau `$D/edition/kernel/check.sh` selon le protocole de qualification de chaque nœud. Ce test n'octroie aucune autorisation réseau. Il exerce les deux hooks sur une socket TCP de test à 127.0.0.1:8080. Le reçu exige les quatre observations suivantes.

- `local_blocked` confirme un refus ordinaire à la même adresse et au même port.
- `health_ok` exige une réponse exacte sur le port client réservé.
- `other_port_blocked` mesure une autre tentative vers la même écoute pendant que l'entrée reste présente.
- `stale_blocked` garde la connexion initiale ouverte et réessaie après l'échéance.

Pour chaque refus, un délai expiré ou un refus explicite doit coïncider avec une progression du compteur de rejets sortants. La présence d'un compteur cumulé reste un indice agrégé. Une erreur de démarrage ou un incident de lecture ne vaut pas preuve de blocage. Cette qualification TCP est distincte des observations HTTP et des huit paires.

Lancer les conducteurs et lecteurs du dossier `$D/edition` en conservant les protocoles de `pilot/contribution`, `pilot/contribution/combined` et `neuvector/live`. La projection recrée les scripts avec les deux digests d'images et l'empreinte ELF du nouveau lot. Conserver les captures et les deux copies privées de chaque tentative. Les dénominateurs prévus par bras restent de 320 créneaux par flux pour les quatre flux, dont 240 créneaux planifiés sous retrait dans les essais concernés. Les intervalles strictement après décision ou après activation ont leurs propres dénominateurs. Aucune mesure HTTP04 ne doit être agrégée à HTTP05.
