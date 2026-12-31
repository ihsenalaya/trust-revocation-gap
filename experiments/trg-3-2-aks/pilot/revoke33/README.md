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

## Comparaison isolée

[Ordre fixé](order.csv) · [Détail des bras](runs.csv) · [Écarts par bloc](paired.csv) · [Médianes et incertitude](summary.csv) · [Attachements](detachment.csv) · [Traces](proof/)

Les deux bras d'une paire emploient le même éditeur de décisions signées, les mêmes sondes et la même image. La lecture périodique constitue le témoin. Le bras watch conserve cette lecture et ajoute le réveil sur retrait signé de [revoke32](../revoke32/watch.go). Les phases de décision et de sonde varient par bloc. Il n'y a pas de NetworkPolicy de quarantaine concurrente dans ces bras. Un PASS de preuve réseau n'implique pas que la cible de délai soit atteinte. Les colonnes delay_goal et fast_delay_goal conservent séparément le seuil de 200 ms.

L'observateur [inspect.go](inspect.go) n'a pas de jeton Kubernetes. Il interroge les programmes directs sur le seul cgroup du Pod encore vivant. La jointure avec les liens de l'agent utilise l'ID de programme par sens. Les identifiants locaux sont pseudonymisés par tentative. Un zéro dans la colonne link_ids_exposed_by_observer indique que le noyau ne fournit pas ces identifiants dans la réponse. La lecture de descripteurs de liens par ID est refusée par le noyau. La disparition des attachements directs se vérifie indépendamment par les requêtes avant, pendant et après, sans ouvrir de descripteur qui prolongerait leur durée de vie. Aucune épingle n'est créée par ces essais et l'inventaire des épingles d'anciens pilotes n'est pas réécrit.

## Rejeu hors ligne

Depuis ce dossier, avec le dossier frère revoke32 présent et des fins de ligne LF

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB replay.py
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
