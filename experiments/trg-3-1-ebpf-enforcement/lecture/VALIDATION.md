# Contrôles de livraison

## Provenance et intégrité

Branche dédiée experiments/trg-3-1-ebpf-enforcement. Parent 124b336251f14b3e25f34b710d4a5b9691485df7, référence expérimentale 76c01618f5ec49505b9accba4ce3d8e60745bc19, main 796b068f7323cc06455b6a17346aa0790b81ef3a lors du contrôle. Les trois partagent le même arbre Git operator adf00586b5ac594ca779f1dba1b24a26ca570bd6. Les [entrées du contrôleur](controller/base.sha256) sont vérifiées avant application des diff dans des copies neuves. Le module de référence et ses objets éditoriaux n’ont pas été extraits à des fins d’édition.

[Avant](checks/before.json), [après construction](checks/after.json) et [après intégration](checks/last-scope.json), les 8 206 fichiers historiques accessibles concordent avec leurs empreintes privées. Dépôt 3 952, campagne 2 409, publication 1 823, sauvegardes 19 et archives 3. Zéro divergence ou fichier indisponible. L’état Git du dossier initial concorde. Le vérificateur de publication contrôle l’arbre de l’index puis celui du commit, les modes et les octets. Sont admissibles uniquement des ajouts sous le nouveau préfixe. Les liens ne sont pas suivis. La vérification avant diffusion rejette les fichiers de clés, configurations privées et chemins de poste. Les réseaux génériques RFC 1918 du validateur définissent les plages de test sans identifier le lab. Aucune clé de signature, TLS ou kubeconfig n’est distribuée.

## Environnement constaté

Windows, Ubuntu 22.04 sous WSL2, noyau 6.6.87.2-microsoft-standard-WSL2, Docker Engine 29.10.2. Les trois nœuds historiques kind rapportent le même noyau, Kubernetes v1.35.0 et containerd v2.2.0. Trois agents Cilium 1.20.6. cgroup v2, bpffs et BTF visibles sur les trois nœuds. Ces propriétés ne garantissent pas la capacité de chargement eBPF, l’identité de chaque socket, le namespace temporel ni les droits de l’agent. [Relevé des nœuds](checks/nodes.json) · [Inspection](checks/target.json) · [Stockage](checks/capacity-end.json)

Le contrôle privé sous verrous sur la cible historique a rendu 75. Pour les deux miroirs, le nom, le propriétaire et la source fichier n’annulent pas la divergence d’UID. La série UTC locale a 481 triplets sur 120 s et une amplitude de 71 014 ns pour une limite de 5 000 000 ns. Ni retrait de saut ni modification de l’horloge. Les espaces de noms temporels diffèrent. Aucune préqualification de terrain ne peut être déduite de ce [diagnostic](checks/clock.jsonl).

Python 3.12.16, cryptography 48.0.1 pour la préparation privée, Go 1.27.5, Clang 15 pour bpfel, module github.com/cilium/ebpf épinglé par [go.mod](agent/go.mod) et go.sum. Les [paquets de compilation](checks/clang.sha256) restent hors du dépôt. Les six artefacts ELF concordent entre constructions. Les huit références d’images locales se répartissent sur 21 blobs, 60 761 392 octets compressés et métadonnées incluses. Le digest de l’index est distinct du digest du manifeste et de celui de la configuration. Les images n’ont été ni importées dans kind ni publiées. Les durées de compilation et de tests locaux ne mesurent pas la réponse de TRG sous charge.

## Rejeux et codes

| Contrôle | Constat |
|---|---|
| Parent C1, archive SHA-256 34cb636a4fbf42eff7260e78d1dd770915c54df50355b4ae8d57f0279203294c | Rejeu complet 0. Le parent attend le code de couverture partielle de 3.0 et l’absence de clôture. 424 tests historiques et 163 vérifications 2.5 recouvrantes |
| 2.5, observation P2 | 43 statuts dont pilotes et invalidité, 336 surveillances, 419 instantanés principaux. Les 30 quarantaines sont rapprochées des sondes pseudonymisées et de l’instant de décision. Le fichier de 61 149 901 octets est épinglé dans [recalculate.py](analysis/p2/recalculate.py) |
| Modèle historique du contrôleur | 8 scénarios et 8 débits théoriques reproduits sur le code original. La série élargie initiale retourne 1, envtest absent et division par zéro dans TestP1DetectionBound |
| Test de régression arithmétique | Contre-exemple déterministe 1 attendu, élargissement du test dans une copie, puis suite interne 0 avec les outils 1.29.0. [Reçu](checks/regression.txt) |
| Réconciliation 3.1 en mémoire | 16 exécutions Go de premier niveau et 37 sous-tests. Inclut la comparaison du chemin de référence avec A-t0. [Détail](controller/verification.txt) |
| Intégration API B/C | Deux exécutions concordantes, 0 chacune. [Expérience locale](integration/README.md) et [phases rapprochées](checks/integration-repeat.txt). Aucun déploiement de Cilium |
| Admission et source | 5 tests Go et 22 sous-tests. Réponses TLS et Ed25519 réelles en test, client API en mémoire. Gabarits réels B et C vérifiés |
| Agent | 11 tests Go et 9 sous-tests, vérification de l’ELF et des aides, test C avec aides substituées et go vet, 0. Aucun programme chargé |
| Vérifieur et plan de sondes | 37 et 5 tests, 0. Les jeux fabriqués ne figurent pas dans les résultats. Le contrôle loopback extrait de l’OCI passe séparément |
| Runtime et contrat | 8 tests des lecteurs de suivi, 7 contrôles de contrat et de seuil, 0. Aucun PID de Pod de test suivi en 3.1 |
| Monitoring | 5 contrôles structurels, 0. 27 panneaux et 16 alertes. Pas de promtool local, aucun test de déclenchement dans Grafana ou Prometheus |
| Livraison | Code 0 exigé pour la concordance hors ligne, 2 pour la couverture terrain. Aucun succès de service inféré du premier code |

Ne pas sommer les exécutions et leurs sous-tests. L’intégrité publique rend les calculs contrôlables. Elle ne démontre ni l’exhaustivité des journaux privés, ni l’efficacité des hooks. Les données publiques historiques proviennent des archives contrôlées. La vérification du journal privé et de la sauvegarde porte sur les empreintes et les identités. Cette livraison n’est pas une nouvelle campagne de signatures 2.5.
