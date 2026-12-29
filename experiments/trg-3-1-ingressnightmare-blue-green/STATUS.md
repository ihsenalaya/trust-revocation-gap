# État au 29 décembre 2026 · TRG 3.1 Blue-Green

**Rejeu logiciel et HTTPS local disponibles. Campagne Kubernetes bloquée avant admission.** Le résultat central et sa portée sont dans [RESULTATS_FR.md](RESULTATS_FR.md). Le [rejeu autonome](REJEU.md) reproduit les chiffres sans relancer les services du laboratoire.

| Périmètre | Prévu | Exécuté | Interprétable | Conforme au contrôle | Défavorable | Inconclusif | Restant |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTPS local, couleurs seules | 2 | 2 | 2 | 2 | 0 | 0 | 0 |
| Détection d'une erreur provoquée | 1 | 1 | 1 | 1 | 0 | 0 | 0 |
| Transfert entre relais, commande programmée | 1 | 1 | 1 | 1 | 0 | 0 | 0 |
| Couplage logiciel API, garde et HTTPS | 1 | 1 | 1 | 1 | 0 | 0 | 0 |
| Pilotes Kubernetes | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| Nominal R, observation | 10 | 0 | 0 | 0 | 0 | 0 | 10 |
| Nominal E, filtrage | 10 | 0 | 0 | 0 | 0 | 0 | 10 |
| À froid, E | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| Incidents et ciblage sur cluster | 10 | 0 | 0 | 0 | 0 | 0 | 10 |

Les cinq contrôles locaux gardent leurs propres dénominateurs. La réponse témoin W004 est un HTTP 400 conservé. La détection de cet échec constitue le critère du contrôle négatif. Les incidents de compilation, d'initialisation et de validation du rendu figurent dans [control](control/README.md) et [deploy](deploy/DRY.md). Les campagnes P1 à P5 restent intactes.

Le terrain totalise **0/34**, dont **0/20 bascules nominales, 0/10 paires**. Zéro tentative de déploiement sur le cluster historique. Tous les verdicts de terrain sont NOT_RUN. Aucun témoin R, aucun comparatif E−R et aucun IC apparié. Voir le [registre par phase et bras](checks/arms.csv), les [sept verdicts par position](checks/field.json) et [l'ordre](plans/order.csv).

## Blocages et conditions de reprise

- [Inspection sous verrou](checks/target.json) à 22 h 10 UTC, code 75. Uniquement la cible historique conservée. Trois nœuds prêts, trois volumes, trois agents Cilium 1.20.6, aucune tentative ouverte et 1 043 fichiers de sauvegarde contrôlés. L'inventaire des Pods système coïncide à 12/14. Les UID des Pods miroirs etcd et kube-apiserver divergent. Ne pas modifier le reçu original. Même sans cette divergence, la cible historique n'est pas le cluster jetable demandé.
- [Préflight local](checks/host.json) à 22 h 11 UTC, code 75. Un cluster, zéro candidat. C dispose alors de 2 000 Mio, soit 10 288 Mio de moins que les 12 288 requis avant création d'une cible Cilium. Les lectures fluctuent et doivent être renouvelées. Le stockage libre logique WSL n'est pas une réserve physique. Docker Desktop 4.103.0, Engine 29.10.2, [noyau WSL 6.6.87.2, BTF, cgroup v2, containerd 2.2.0, Kubernetes 1.35.0](checks/nodes.json). Aucune validation du chargement eBPF.
- Docker ne contient que l'image kind utilisée par les trois conteneurs et la base BusyBox du protocole historique, 6,76 Mo classés récupérables par Docker. Aucun cache de build Docker. Aucune image TRG nouvelle importée sur le poste. Les trois archives d'envoi temporaires de 42 997 760 octets ont été retirées de la mémoire temporaire après comparaison des empreintes. Aucune purge de volume ni modification VHDX.
- La [construction ACR](checks/acr.json) et la [suppression du registre et du groupe](checks/azure-cleanup.json) sont acquises. Aucune VM, aucun AKS, aucune identité cloud dans les tests. Les images historiques ont été vérifiées en flux sans lancement.

**Étape suivante.** Relever la capacité avec `python3 -I -B deploy/preflight.py`. Il faut une cible dédiée autorisée, isolée, sans donnée réelle, avec capacité physique suffisante. Prévoir un contrôle de bon fonctionnement des hooks sur charge inoffensive, une preuve paquet par paquet indépendante, une qualification du canal de commande et une préqualification d'horloge avant le premier pilote. Précharger les images vérifiées hors du banc. Aucun autre essai terrain avant ces contrôles. Les [instructions de déploiement](deploy/README.md) détaillent le travail restant. La création d'un cluster ou un nouveau provisionnement cloud nécessite un accord distinct.
