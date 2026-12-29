# TRG 3.1 · Retrait ciblé et bascule Blue-Green

**Verdict scientifique au 29 décembre 2026 — partiellement confirmé en logiciel, confinement indéterminé.** Le retrait signé de l'autorisation de Blue a précédé le refus de ses demandes d'admission synthétiques et la bascule vers Green sur un banc local. Une période de service Blue subsiste après la décision. Aucune mesure ne permet encore de dire quand le webhook historique devient inaccessible, si un Pod Blue pourrait redémarrer, ni quand cesserait sa capacité de communication.

## Ce qui a réellement été exécuté

Le [contrôle couplé](bridge/README.md) a exécuté un serveur d'API et etcd éphémères, le code de décision et la garde en TLS, un générateur indépendant, un proxy HTTPS, deux relais TLS et un backend commun. Les deux couleurs sont des relais de test sur la boucle locale WSL. Aucun nœud ou Pod, aucune exécution des images ingress-nginx, aucun attachement de filtre au noyau. L'unité est un contrôle local unique en 110 s. La garde a reçu des AdmissionReview directement. La délégation de ces requêtes par le serveur d'API reste à qualifier.

| Propriété | Observation dans le contrôle couplé | Verdict sur la cible demandée |
|---|---|---|
| Retrait ciblé | Décision Blue persistée et relue. Green reste autorisée. 12 demandes d'admission, 2 acceptées avant retrait, puis 5 refus de A et 5 accords pour B | PASS sur les appels logiciels. Admission des vrais Pods NOT_RUN |
| Protection de Blue | La publication de la consigne est horodatée. Aucun rejet de webhook attribuable au noyau mesuré | NOT_RUN |
| Transfert des nouvelles opérations | 134 opérations choisies sur Blue puis 306 sur Green, sans retour vers A | PASS sur relais. Ingress NOT_RUN |
| Continuité HTTPS | 440/440 premières tentatives, 110/110 témoins, 49/49 battements. Aucune erreur de contenu ou de délai observée | PASS sur relais. R/E NOT_RUN |
| Validation Ingress | Schémas valides, aucune opération de validation prise en charge par un véritable ingress-nginx | NOT_RUN |
| Isolement final | La consigne full a été persistée. Aucun trafic ingress/egress de Pod vivant observé | NOT_RUN |
| Non-régression Green | Autorisation maintenue et 306/306 réponses servies après la bascule locale | PASS sur relais. Sous filtre NOT_RUN |

Le [rejeu HTTPS](bridge/https/quality.json) distingue 220 connexions courtes neuves, quatre connexions réutilisables pour 220 appels et une session longue, soit 225 connexions clientes métier. Les 110 témoins directs sont séparés. Le flux long conserve sa connexion et sa destination. Une requête ultérieure sur une connexion cliente conservée ouvre un nouveau saut en amont. Ce montage ne maintient pas toutes les connexions TCP entre le proxy et les relais.

## Fenêtre de service après retrait

T0 est borné par l'écriture acquittée de l'ancre Blue REVOKED à +30,032191 à +30,037306 s du premier créneau. La largeur de 5,115 ms est une incertitude sur l'écriture. La garde d'horloge de 5 ms porte sur la variation UTC moins monotone. Le diagnostic WSL indépendant sur 481 lectures a donné 0,052669 ms. Dans le contrôle couplé, les variations observées sont de 0,004108 ms sur les points Go et 0,045668 ms dans les traces HTTPS. Le domaine monotone commun permet le rapprochement local. Cela ne qualifie pas les horloges de nœuds distincts.

| Repère | Intervalle après T0 sur le banc |
|---|---:|
| Relecture concordante du statut et de l'ancre | 0,109 à 0,114 s |
| Accusé du repère revoke du proxy | 0,371 à 0,376 s |
| Accusé du changement de destination | 3,243566 à 3,248681 s |
| Première réponse Green complète | 3,476 à 3,481 s |
| Fin du flux L000 déjà engagé sur Blue | 7,983 à 7,988 s |
| Consigne full persistée | 8,995 à 9,005 s |
| Accusé technique retire | 15,223 à 15,228 s |

**Contre-exemple à une interruption immédiate du service Blue.** Après la borne haute de T0, le client a émis et reçu 13 requêtes courtes sur Blue, de M0121 à M0133. Il s'agit de six connexions neuves et de sept requêtes sur des connexions existantes. Douze sont postérieures à l'accusé revoke. La dernière, M0133, se termine à +33,257517 s du début du banc. La première nouvelle connexion servie par Green est M0134. Après le changement de route, seul L000, démarré auparavant, s'achève sur Blue. Voir le [détail par requête](bridge/https/results/requests.csv) et les [marqueurs indépendants](bridge/control.json).

Le changement de route à +33 s était programmé et conditionné par les vérifications de la garde. Son accusé mesure le pilotage local. La boucle de réconciliation a été appelée aux échéances du pilote. Le délai de détection automatique et la latence intrinsèque d'un répartiteur de production restent inconnus. Le repère retire, reçu au-delà de 15 s, ne prouve aucune expiration. La consigne full précède l'échéance, sans observation d'une activation noyau. **T_protection, T_bascule sur Ingress et T_isolation restent non mesurés.** La cible secondaire d'une seconde demeure sans verdict.

## Charge, étalonnage et contrôles négatifs

Durées depuis le créneau prévu jusqu'à la réponse complète, en ms. Les distributions sont descriptives par requête sur un seul hôte. Les quatre premières lignes relèvent du [protocole local initial](traffic/README.md). La cinquième a son [propre gel](bridge/CONTRAT.md).

| Configuration | Réussites | Témoin | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|---:|
| Blue seule | 440/440 | 110/110 | 8,017 | 10,505 | 17,890 | 44,984 |
| Green seule | 440/440 | 110/110 | 8,351 | 11,212 | 16,297 | 27,936 |
| Erreur volontaire | 40/40 | 9/10 | 8,249 | 12,721 | 29,273 | 29,273 |
| Bascule locale programmée | 440/440 | 110/110 | 8,355 | 10,650 | 13,517 | 38,585 |
| Bascule couplée à la décision | 440/440 | 110/110 | 9,197 | 13,386 | 20,017 | 40,259 |

W004 a renvoyé le HTTP 400 intentionnel. La détection a conservé l'échec. La charge métier offerte et achevée est de 4 requêtes/s. Sur le contrôle couplé, la pause client maximale de L000 atteint 250,343 ms. Le coût CPU et le pic RSS par processus sont dans les [mesures locales](bridge/https/results/costs.csv). Les profils de ressources des Pods, le surcoût eBPF à charge égale et les différences R/E n'ont aucun échantillon. Aucune estimation appariée, puissance ou généralisation à une bascule réelle ne découle de ces requêtes.

## Autorité, signatures et chaîne d'exécution

Les [deux descripteurs OCI](provenance/) identifient les index officiels et leurs manifestes linux/amd64. Vérification en flux du contenu de 30 descripteurs de couches, dont des couches partagées. Cosign 2.5.3 a validé chaque signature d'index avec identité de publication Kubernetes, émetteur Google et preuve Rekor. Les mêmes assertions sont vérifiées [après le premier retrait](checks/post-signature.json) et [après le contrôle couplé](checks/after-bridge.json). Aucune identité CRI n'est disponible. Une imprécision de vocabulaire du contrat couplé gelé appelle une précision. Les constantes imageA et imageB du [code exécuté](control/main.go) désignent les manifestes de plateforme reliés aux index signés. Elles valent respectivement `14b086ca…c92bb` et `5c2a1b6c…a6180`.

L'avis de sécurité a été contrôlé par consultation des sources officielles. La décision du laboratoire est une règle Ed25519 explicite pour ce composant, ces versions, les deux références et les UID de la portée de test. La clé de l'autorité locale est distincte de celle de l'éditeur. La fixture d'attestation est synthétique et le contrôleur ne relit pas le journal de transparence. Le [collecteur de vulnérabilités](control/README.md) classe CRITICAL en UNTRUSTED. Les [quatre tests](checks/collector.txt) utilisent des entrées contrôlées. Syft absent, aucun balayage automatique des deux images n'a été exécuté. Le verdict REVOKED est dû à l'avis local signé. Il n'est attribuable ni à la signature amont ni au scanner.

## Limites de sécurité et de validité

Le [programme eBPF](enforcer/README.md) compile pour les bras R et E. Le mode E prévoit un bail borné à 14 s au maximum et une fraîcheur des pairs de deux secondes. Pendant le drainage, il vise le TCP IPv4 entre proxy et port 443 de Blue et entre Blue et port 8080 du backend, y compris les réponses. Les flux de validation sur 8443 ne sont pas inclus. L'exception laisse possibles des appels métier supplémentaires depuis le proxy autorisé. Elle ne distingue pas les chemins HTTP sur TLS. Une bascule effective du proxy est donc indispensable. Le suivi des correspondances cgroup, la prise en charge de connexions établies, le refus bidirectionnel et le maintien sous panne restent à mesurer.

La garde accepte les propriétaires conformes et peut refuser conservativement une autorisation pendant un renouvellement. Le RBAC des contrôleurs Ingress permet de lire les Secrets de leur namespace, incluant la clef TLS de l'autre couleur. Cette limite exige des secrets jetables. Une rupture d'isolation du proxy ou une compromission suspectée impose de renoncer au drainage. Le dispositif ne démontre ni reproduction de l'exploitation ni absence de compromission. Les compteurs agrégés du programme ne suffisent pas à établir les cinq refus individuels. Le [vérifieur](orchestrator/effects.py) exige la collecte correspondante, une continuité runtime et des témoins, et classe les preuves incomplètes comme indéterminées. Le canal de commandes du proxy via exécution autorisée sur le Pod et la remise à zéro entre essais restent à qualifier.

## Références contrôlées

L'[avis CVE-2025-1974](https://github.com/kubernetes/kubernetes/issues/131009) identifie le correctif historique v1.12.1. L'[analyse Kubernetes](https://kubernetes.io/blog/2025/03/24/ingress-nginx-cve-2025-1974/) explique le rôle du webhook et la mesure de mitigation. Kubernetes a [confirmé le retrait du projet le 24 mars 2026](https://kubernetes.io/blog/2026/04/22/kubernetes-v1-36-release/). Les deux images sont réservées au laboratoire. Les critères s'appuient également sur les documentations [admission et échec fermé](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#failure-policy), [terminaison des Pods](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/#pod-termination-flow) et [vérification de la signature des artefacts](https://kubernetes.io/docs/tasks/administer-cluster/verify-signed-artifacts/).
