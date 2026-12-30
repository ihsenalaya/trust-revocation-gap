# Calibration TCP de la feuille cgroup

Ce contrôle hors matrice mesure un filtre déjà disponible dans l'image de référence **3.1**. Le nouveau démon 3.2 et le contrôleur complet ne sont pas dans le chemin de cette calibration. La preuve attendue porte sur une feuille cgroup v2 d'un seul conteneur, sur un nœud préalablement qualifié par [kernel/check.sh](../kernel/check.sh). Aucun résultat AKS ne peut être déduit de la compilation.

## Périmètre et chronologie

Trois Pods dédiés partagent le même boot Linux. Chaque rôle recoupe nodeUID, boot ID, identités de Pod, offsets temporels à zéro et images. Aucun token de service, volume hôte, mode privilégié, Service, accès au socket CRI ou changement Cilium. Les deux rôles sans filtre abandonnent toutes les capacités. Seule la cible ajoute BPF et NET_ADMIN, toujours avec RuntimeDefault et sans élévation de privilèges. Le contrôle abandonne l'essai si la cible n'est pas PID 1, si un autre processus est présent, si le cgroup a des descendants ou si la feuille, l'objet ELF ou l'un des liens ne concorde pas. Les descripteurs des deux liens n'ont pas de pin et disparaissent à la sortie. Chaque Pod a une limite de 125 s.

Le client indépendant contacte la cible et un témoin. La cible émet aussi vers le témoin. Chaque relation utilise un flux TCP IPv4 neuf par requête et un flux TCP IPv4 persistant sans reconnexion. Les sockets persistantes s'ouvrent sous le filtre initialement autorisé, avant le retrait. Le serveur réémet le numéro de requête et son UID. Les deux côtés conservent les horodatages. Aucune retransmission applicative. Les retransmissions TCP restent actives.

La clé Ed25519 de laboratoire est créée par la commande, jamais envoyée aux Pods, puis retirée du répertoire temporaire dédié. Le processus cible génère une valeur aléatoire de 32 octets. Trois ordres préengagés lient cette valeur au run, namespace, UID du nœud, boot, UID cible et témoin, digest d'image, SHA-256 ELF, cgroup, génération, état et échéance relative. Le client transmet le lot signé une fois. Le processus le vérifie, puis revérifie chaque ordre à son échéance. Le moment de vérité local est la seconde vérification de chaque ordre, champ `accepted_ns`. L'ordre a été préparé auparavant. Ce dispositif ne mesure ni la détection de retrait, ni la diffusion par l'API, ni le délai depuis une décision distante.

| Valeur fixée avant mesure | Choix |
| --- | --- |
| Départ | Autorisation génération 1 et lecture des deux liens. Début des sondes 1,2 s après |
| Charge | 40 essais par flux, cadence 200 ms, délai de réponse 130 ms, fenêtre de 8 s |
| Retrait | Génération 2 à +2,5 s |
| Rétablissement | Génération 3 explicite à +5,5 s |
| Acceptabilité | Retard d'émission ou d'évaluation ≤ 50 ms, dispersion UTC–monotone ≤ 5 ms, même boot et offsets nuls |
| Bande stable | Au moins cinq tentatives consécutives refusées ou expirées entièrement dans la fenêtre fermée de chaque flux visé |
| Témoins | Les deux flux témoins doivent rester disponibles. Au moins cinq succès par flux ciblé avant le retrait et après la levée |

Le processus vérifie la valeur relue après chaque mise à jour et les deux liens. Les deux directions doivent présenter une hausse des refus, des SYN et des paquets avec données sans hausse des passages durant la fenêtre protégée. Les compteurs agrégés ne lient pas chaque paquet à une tentative. Le lecteur rapproche les envois et les réceptions, les réponses, les ports et les identifiants de connexion. Une réception pendant le blocage d'une émission initiée après activation du retrait constitue un échec. Les données encore dans TCP pendant le refus peuvent arriver après la réautorisation. Le lecteur les isole dans `delayed_deliveries_after_restore`. Une interruption de collecte, une ambiguïté, un trou ou un compteur insuffisant interdisent une conclusion positive. Les dates ne sont comparées qu'entre processus du même domaine monotone vérifié.

L'ABI de la feuille met parent et enfant à l'identifiant réel de cette même feuille, ce que permet **uniquement le filtre 3.1 qualifié**. Le filtre 3.2 de production expérimentale exige un cgroup parent et un enfant distincts. Aucune conclusion sur son attachement au Pod, la tenue après panne, l'admission ou l'arrêt des processus ne peut être tirée de cette calibration.

## Construction et exécution privées

Fournir au build le Dockerfile, main.go, traffic_test.go et les deux fichiers go.mod et go.sum non modifiés du [module 3.1](../../trg-3-1-ebpf-enforcement/lecture/agent/). Le paramètre de construction REGISTRY désigne le registre autorisé. Identifier ensuite l'image `trg/traffic` par digest. L'ELF autorisé est la copie exacte de l'image du laboratoire utilisée par le contrôle préalable. Son SHA-256 est `e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd`.

Utiliser le seul contexte privé autorisé, une période sans autre mesure, un répertoire neuf et un nom d'essai non réutilisé. Renseigner depuis l'inventaire validé KUBE_SYSTEM_UID, NS_UID, NODE_UID, BOOT_ID, IMAGE_DIGEST avec le préfixe sha256 et LEAF_RECEIPT avec le chemin du JSON complet de qualification pour ce nœud. Seuls les namespaces trg31-hc-a ou trg31-hc-u sont acceptés. Bash, jq, OpenSSL 3, sha256sum et kubectl sont nécessaires.

```bash
set -euo pipefail
umask 077
bash check.sh "$RUN" "$NODE" "$REGISTRY" dry "$NS"
rc=0
bash check.sh "$RUN" "$NODE" "$REGISTRY" execute "$NS" || rc=$?
if [[ -d $RUN ]]; then tar cf - "$RUN" | base64 -w0; echo; fi
exit "$rc"
```

La sortie tar encodée contient des identités du laboratoire. La conserver uniquement dans le stockage privé. Les erreurs techniques demandent de conserver le premier reçu. Ne pas publier les journaux bruts. Après transfert, valider SHA256SUMS dans les deux copies et vérifier son empreinte depuis un canal de confiance. Lire les journaux sans appeler le cluster avec Python et cryptography.

```bash
python3 -I -B test_replay.py
python3 -I -B replay.py "$RUN" --sha256 "$COPY_A_SHA256"
```

Le code 0 du lanceur indique une collecte terminée. Pour le lecteur, 0 signifie PASS, 1 FAIL et 2 INCONCLUSIVE. Le contrôle d'authenticité suppose que l'image, le lanceur et la clé publique obtenue depuis la copie authentifiée sont de confiance. L'identité de la clé seule ne suffit pas à prouver la provenance du lot.

Le nettoyage est séparé. Placer les deux empreintes du manifeste récupérées indépendamment dans COPY_A_SHA256 et COPY_B_SHA256, puis exécuter `bash cleanup.sh "$RUN"` avec les mêmes identités et les fichiers du lot. Cette commande limite le retrait aux trois Pods terminaux de ce run et exige des préconditions UID et resourceVersion. Elle ne modifie ni les namespaces, ni les autres ressources, ni les archives.

## Vérifications logicielles

La compilation Linux de contrôle a repris directement guard.c de 3.1 hors du cluster avec Go 1.27.5 et Clang 15.0.7. Les trois tests Go et go vet passent. Cette compilation locale de contrôle est distincte de l'ELF de l'image ACR et ne l'autorise pas. Les huit tests en mémoire du lecteur portent sur les lacunes, le trou de télémétrie, les doublons, la substitution de socket et la différence entre livraison pendant le refus et transmission différée après réautorisation. La syntaxe des scripts, ShellCheck et le rendu des trois profils de sécurité ont été contrôlés sans appel au cluster.

## Transfert AKS

L'image Run Command de cette exécution disposait de tar, sans gzip. Utiliser un tar sans compression dans le terminal, puis compresser hors du shell de commande avant l'écriture sur les deux comptes. Un échec du premier transfert doit préserver les trois Pods terminés et leurs journaux. [recover.sh](recover.sh) est limité à la première acquisition sur le premier nœud. Utiliser les mêmes paramètres que check.sh, avec `recover` au lieu de `execute`. Cette lecture extrait la clé publique, les commandes signées et les UID depuis les trois objets encore présents. Elle vérifie les processus terminés et les journaux puis génère un second manifeste à partir des octets relus. Elle n'envoie aucune sonde et ne reconstitue pas le code de sortie initial perdu.
