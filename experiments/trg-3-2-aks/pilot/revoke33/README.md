# TRG 3.2 — retrait effectif, validation sur deux nœuds AKS

Le [plan](DESIGN.md) distingue deux vérifications. Le [contrôleur intégré](integrated.csv) exécute la chaîne de retrait à partir d'une source de laboratoire signée. Les [blocs appariés](paired.csv) mesurent séparément l'effet de la notification sur le chemin eBPF isolé. Leurs dénominateurs sont distincts.

## Chaîne intégrée

| Délai en ms depuis la décision du contrôleur | A | B |
|---|---:|---:|
| Notification authentifiée | 11,30 | 11,68 |
| Fin de lecture vérifiée | 112,15 | 98,22 |
| Carte eBPF relue | 129,52 | 110,81 |
| Début stable, sonde auxiliaire 20 ms | 141,21 | 125,92 |
| Confirmation auxiliaire | 401,22 | 385,93 |
| Début stable, sonde primaire 250 ms | 321,75 | 326,03 |
| Confirmation primaire | 1 502,13 | 1 506,65 |

**Contre-exemple conservé.** Les deux retraits aboutissent à REVOKED/applied, avec la carte déjà fermée pendant l'état opérationnel pending. Les quatre flux ciblés ont chacun réussi une requête après la décision, avant fermeture, soit 4/60 sur chaque nœud. Après activation et la marge de 5 ms, aucune réception sur 112 tentatives principales et 738 opérations auxiliaires ciblées. Les témoins ont réussi 224/224 échanges primaires et 700/700 auxiliaires.

**Attribution partielle.** Les programmes eBPF ingress et egress ont effectivement rejeté des paquets. Le compteur SYN entrant reste nul dans les deux intégrations. La NetworkPolicy est également active et peut arrêter une tentative en amont. L'attribution exclusive de tous les refus à eBPF reste INCONCLUSIVE. Une perte de connectivité seule n'est jamais créditée au filtre. Les observations des quatre flux primaires datent le début stable au-delà de 200 ms. Le résultat auxiliaire plus précoce complète cette mesure et conserve les délais d'origine.

[control/control.go](control/control.go) fournit le stimulus Ed25519 par HTTP local et appelle le pas natif du contrôleur sur le client Kubernetes réel. Il exécute évaluation, signature, CAS, action, publication du canal et mise à jour de l'ATA. Le démarrage se fait à zéro réplique. Après le premier accord valide, une réplique sert de cible. [native.go](native.go) utilise le lecteur de l'agent, vérifie le journal autour de l'ATA, du canal et de l'ancre, la filiation Deployment, ReplicaSet et Pod, l'image, le conteneur et le cgroup. Les deux rapports successifs par nœud sont signés et chaînés. L'agent interroge le noyau et modifie réellement sa carte de contrôle. Les sondes sont des processus indépendants. Cette validation porte sur le chemin de retrait du contrôleur, pas sur l'admission avant le premier paquet, la persistance après redémarrage, la détection d'une CVE réelle ou le comportement de la boucle sous charge. L'init du pilote vérifie le boot, la cible attend le plan pour émettre.

La relecture entre read_start et T1 dure 100,82 ms sur A et 86,52 ms sur B. C'est l'étape mesurée la plus longue entre décision et activation dans ces deux essais. Il reste à distinguer le coût du réseau, celui des lectures Kubernetes et celui des vérifications. Aucune conclusion de causalité sur chacun de ces coûts séparés n'est possible ici.

## Comparaison isolée

[Ordre fixé](order.csv) · [Détail des bras](runs.csv) · [Écarts par bloc](paired.csv) · [Médianes et incertitude](summary.csv) · [Attachements](detachment.csv) · [Traces](proof/)

Les deux bras d'une paire emploient le même éditeur de décisions signées, les mêmes sondes et la même image. La lecture périodique constitue le témoin. Le bras watch conserve cette lecture et ajoute le réveil sur retrait signé de [revoke32](../revoke32/watch.go). Les phases de décision et de sonde varient par bloc. Il n'y a pas de NetworkPolicy de quarantaine concurrente dans ces bras. Un PASS de preuve réseau n'implique pas que la cible de délai soit atteinte. Les colonnes delay_goal et fast_delay_goal conservent séparément le seuil de 200 ms.

Les 20 blocs prévus sont complets, dix par nœud. Les 40 bras ont des preuves exploitables. Chaque colonne de délai présente la médiane de 20 observations, en ms à partir de la décision. Les écarts sont calculés dans chaque bloc avant de prendre la médiane. Les IC descriptifs à 95 % utilisent 5 000 rééchantillonnages de blocs stratifiés par nœud.

| Mesure | Périodique | Notification | Écart apparié [IC 95 %] |
|---|---:|---:|---:|
| Activation vérifiée, borne haute | 512,91 | 24,97 | −488,93 [−686,46 à −286,60] |
| Début stable, sonde primaire | 636,07 | 148,29 | −501,49 [−750,10 à −250,21] |
| Confirmation primaire | 1 817,38 | 1 328,61 | −502,39 [−749,75 à −249,93] |
| Début stable, sonde auxiliaire | 530,69 | 40,01 | −489,87 [−681,31 à −289,99] |
| Confirmation auxiliaire | 790,57 | 300,01 | −489,86 [−681,30 à −290,03] |

Le seuil strict de 200 ms exige que la carte soit activée, que des rejets soient constatés aux deux points d'attachement et que l'intervalle de refus stable ait commencé. La mesure primaire atteint ce seuil dans 0/20 bras périodiques et 14/20 avec notification. L'auxiliaire atteint 4/20 et 20/20. Elle couvre deux sessions persistantes, avec une mesure toutes les 20 ms. La primaire couvre aussi les nouvelles connexions. Les deux sondes tournent ensemble dans les deux bras. Le début d'une série de refus est déterminé rétrospectivement. La cinquième expiration ne confirme jamais le résultat en moins de 200 ms.

**Six dépassements du seuil primaire avec notification.** Dans A03, B04, A08 et B09, le premier créneau primaire après la décision arrive déjà après 200 ms. Dans A06 et B07, quatre requêtes par bloc ont réellement réussi avant l'activation. Le créneau suivant situe le début stable vers 260 ms. Les six dépassements restent dans le calcul.

| Comptage des échanges | Périodique | Notification |
|---|---:|---:|
| Réponses principales réussies, départ après décision + 5 ms | 172/1 200 | 8/1 200 |
| Réceptions principales, départ après activation + 5 ms | 0/1 028 | 0/1 192 |
| Réceptions auxiliaires, départ après activation + 5 ms | 0/6 684 | 0/7 662 |
| Succès témoins primaires | 2 240/2 240 | 2 240/2 240 |
| Succès témoins auxiliaires | 7 000/7 000 | 7 000/7 000 |

**Limite de la coupure.** Le [recalcul par flux](boundaries.csv) dénombre aussi, sans marge temporelle, les départs strictement postérieurs à la borne haute d'activation. Sur les 42 exécutions, aucune réception parmi ces 17 434 départs ciblés. Il s'agit d'un contrôle des traces, sans indépendance statistique des messages. Un message déjà en vol dans le bras A03 avec notification a été reçu après la mise à jour. Son écriture se termine à 25,097 ms, la mise à jour est encadrée entre 25,157 et 25,164 ms et la réception est observée à 25,331 ms. Aucune réponse n'est revenue. Le filtre ne retire pas les octets déjà passés.

Une erreur de découpage du transfert de l'archive B04, second bras, a été corrigée en délimitant la fin sur une ligne entière. L'archive de la même tentative a été relue et vérifiée. Aucune mesure n'a été remplacée.

## Détachement et périmètre

L'observateur [inspect.go](inspect.go) n'a pas de jeton Kubernetes. Il interroge les programmes directs sur le seul cgroup du Pod encore vivant. La jointure avec les liens de l'agent utilise l'ID de programme par sens. Les identifiants locaux sont pseudonymisés par tentative. Un zéro dans la colonne link_ids_exposed_by_observer indique que le noyau ne fournit pas ces identifiants dans la réponse. La lecture de descripteurs de liens par ID est refusée par le noyau. La disparition des attachements directs se vérifie indépendamment par les requêtes avant, pendant et après, sans ouvrir de descripteur qui prolongerait leur durée de vie. Aucune épingle n'est créée par ces essais et l'inventaire des épingles d'anciens pilotes n'est pas réécrit.

Les [42 séquences de détachement](detachment.csv) comprennent une observation initiale vide, la présence des deux programmes attendus et trois observations finales vides sur le même cgroup actif. L'examen du dernier échantillon vide se termine entre 201,12 et 300,05 ms après fermeture du second lien. Ce délai inclut la cadence de vérification. Il ne date pas la destruction d'un lien. Sur les 84 lectures directes de liens par identifiant, le noyau a répondu EPERM 84 fois. L'absence d'attachements à cette cible est vérifiée. La destruction globale de chaque objet noyau reste indéterminée.

Le [registre de nettoyage](scope.csv) relie les 42 essais aux empreintes des archives. L'[audit des identités](check_scope.py) retrouve deux nœuds sans changement de démarrage, 252 Pods distincts et 566 objets temporaires inventoriés. L'absence des objets de ces essais a été contrôlée après suppression dans les deux namespaces utilisés. Les heures UTC du registre datent la confirmation du contrôle par lot. Aucune conclusion sur les ressources étrangères à cette série.

## Rejeu hors ligne

Depuis ce dossier, avec le dossier frère revoke32 présent et des fins de ligne LF

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB replay.py
python3 -IB boundaries.py
python3 -IB test_attachments.py
python3 -IB test_fast.py
python3 -IB test_measure.py
```

[Audit privé](audit.py) et [export](export.py) vérifient les empreintes des archives, les signatures de la source et du contrôleur, les rapports signés intégrés, le journal, les UID, les digests exécutés, les états, les compteurs et les mesures. Les fichiers publics permettent de recalculer les résultats à partir des traces TCP et des événements du noyau. Les signatures originales comportent des identifiants privés et ne sont authentifiables qu'avec les archives privées.

À partir du contexte C21 construit par [build_roles.py](../reauth21/build_roles.py), utiliser les mêmes étapes que [revoke32](../revoke32/README.md) jusqu'au module projeté de reauth23/inflight/bounded. Les scripts écrivent exclusivement dans des sorties neuves.

```sh
CLANG=clang-15 bash build.sh "$SORTIE2/agent/agent32" "$SORTIE_AGENT"
bash control/build.sh "$CONTEXTE_C21/control" "$SORTIE_OPERATEUR/operator"
```

Les deux images exécutées proviennent de ces sorties. Le digest de l'agent et des sondes est `sha256:5651b80be3959a1648f1e88c8f03e110b53082477fbaed2ad401adc10cb82326`. Celui de l'opérateur intégré est `sha256:4f399a574a416b45b7d596506387aeab8fe1b0d20f5dce4628591bb0b04c810c`. Les hooks réutilisent l'ELF de revoke32. Le lanceur [run.sh](run.sh) prend l'identifiant inédit, le mode, le nœud, son boot, l'UID du cluster, l'image par digest, la famille, la phase en ms, lead_ms puis l'image du contrôleur. Utiliser uniquement le laboratoire dédié autorisé. Sauvegarder l'archive privée transmise en base64, extraire dans le dossier du run et conserver l'archive sous log.tar. [close.sh](close.sh) lit names.txt (un run par ligne) et refs.json (tableau des kind, ns, name et uid issus des reçus). Il revérifie les identités avant retrait des seuls objets de l'essai.
