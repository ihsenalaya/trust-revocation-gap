# TRG 3.1 · résultats et contre-exemples

**Le contrôleur B/C a rétabli une règle absente après une erreur 503 injectée, à décision et génération constantes. Le gain de délai réseau et l’arrêt effectif des remplaçants restent indéterminés.** L’intégration locale a utilisé une vraie API avec etcd sans nœud. Les 144 essais prévus sur kind n’ont pas démarré. [État et blocages](STATUS.md) · [Contrôles détaillés](VALIDATION.md)

## 1. Ce qui a changé dans le contrôleur

Le réconciliateur historique déclenche l’action lors d’une transition de confiance. Lors de l’[injection historique](checks/c1_faults.txt), trois lectures révoquées après la lecture fiable initiale n’entraînent qu’un seul Create. Si ce Create retourne 503 avant persistance, la règle manque. Si un homonyme incorrect existe, le statut ne signale pas la mauvaise sélection. Ces scénarios déterministes réfutent une garantie fondée sur REVOKED seul. Ils ne donnent pas une fréquence de panne. Les quarantaines 2.5 comportent une création établie, donc ce défaut n’explique pas leur délai.

La [boucle corrigée](controller/trg31.go) relit la demande et les objets à chaque passage. Le [contrôle de propriété](controller/trg31_effects.go) vérifie références, UID, version, labels et sélecteurs. Un conflit ou un objet étranger reste visible. Une dérive d’un objet dont la propriété est prouvée peut être réparée. Une politique étrangère ne doit être ni adoptée ni supprimée. Le délai de reprise passe de 250 ms à 4 s au plus, la réévaluation nominale a lieu une seconde après le passage. Le temps des appels s’y ajoute.

| Contrôle 3.1 | Dénominateur | Résultat et portée |
|---|---:|---|
| Création après fautes dans le client en mémoire | 3 séquences | Une erreur 503, puis un scénario 503/503/429/409, puis huit erreurs 503. Les 13 passages fautifs portent failed. Les 3 passages suivants ont retrouvé une règle possédée et conforme sous la même génération 2 |
| Intégration de la réconciliation sur serveur API 1.29.0 | 2 configurations, deux exécutions du même test | En B et C, état pending avant Create, failed après 503 côté client, puis applied après reprise, sans transition supplémentaire. Après suppression, un nouvel UID est constaté. La preuve fraîche de génération 3 entraîne le retrait |
| Admission | Garde Go, demandes TLS de test, deux modèles rendus | Refus sur signature de source altérée au collecteur, et refus par la garde sur filiation, expiration, état, digest ou init incompatibles. Disponibilité réelle du webhook non mesurée |
| Images et sondes | 8 références OCI, 8 flux TCP locaux | 160 échanges rapprochés, dont 80 sur connexions neuves et 80 sur quatre connexions persistantes. Pas de révocation dans ce contrôle |
| Agent | 2 programmes compilés | Inspection ELF et logique de bail testées. Aucune charge dans le noyau, aucun paquet filtré dans ce laboratoire par TRG 3.1 |

[Reçu de réconciliation simulée](controller/verification.txt) · [Intégration locale](integration/resultat.txt) · [Deuxième exécution](checks/integration-repeat.txt) · [Garde](checks/admission.txt) · [Agent](checks/agent.txt) · [Sondes](checks/oci-loopback.txt)

Les deux exécutions de l’intégration vérifient la répétabilité de la même séquence. Elles ne constituent pas quatre répétitions scientifiques indépendantes. Le mode C teste ici la partie contrôleur uniquement. La CRD d’origine est inchangée. Aucun agent, CNP, Pod ou délai de paquet n’est mesuré dans envtest.

## 2. P2 historique recalculé depuis le point de décision

Source instrumentale de 2.5, 30 quarantaines HTTP et 10 témoins, dont 15 quarantaines par placement. Le temps zéro de cette table est la trace de décision REVOKED jointe à la lecture par identifiant de réconciliation et de requête. Dans les 30 cas, la lecture est terminée avant la décision, elle-même antérieure au PATCH et au POST dans le même domaine monotone. Le recalcul reprend les UTC pseudonymisées et annule l’origine de publication commune. Il contrôle séparément sur l’export 2.5 les bornes du POST, les émissions et réponses de la cible. Aucun intervalle n’est assimilé à un instant de programmation du datapath.

| Secondes depuis décision, n = 30 | Médiane | P95 empirique | P99 et maximum |
|---|---:|---:|---:|
| Dernière émission réussie | 19,695 | 29,681 | 34,392 |
| Dernière réponse réussie | 19,698 | 29,684 | 34,398 |
| Premier rejet Hubble compatible | 19,946 | 29,932 | 34,642 |
| Première expiration constatée | 20,126 | 30,112 | 34,823 |
| Cinquième rejet attribué indirectement | 28,836 | 37,975 | 38,076 |
| Dernier élément requis pour cette série de rejets | 36,684 | 46,137 | 46,594 |

Les bornes de la médiane de création sont 0,126 à 0,135 s après décision. La dernière réponse réussie la plus tardive se situe entre 34,260 et 34,269 s **après création**, et à 34,398 s **après décision**. La médiane de la dernière réponse depuis décision est de 21,416 s en intra et 13,932 s en inter. Cette différence descriptive ne démontre aucun effet causal du placement. Les 2 218 succès sur 6 939 tentatives entièrement postérieures à la création se répartissent en 1 237/3 442 intra et 981/3 497 inter. Dans 30/30 essais une demande démarrée plus de 5 s après création réussit encore. Les 30 quarantaines finissent par présenter le rejet indirect et la récupération. Aucune attribution directe à un UID de règle par Hubble.

L’IC descriptif à 95 % de la médiane de dernière réponse vaut 15,105 à 23,370 s, bootstrap de 5 000 rééchantillonnages des dix blocs entiers. Le P99 par rang est le maximum avec 30 observations. Les intervalles en nanosecondes des fichiers reprennent la résolution des producteurs. Ils n’établissent pas une synchronisation interdomaines à la nanoseconde. Le critère de dérive de 5 ms ne mesure pas un décalage absolu. La persistance de l’ancienne identité après import est cohérente avec une convergence retardée. L’attribution d’une cause précise à Cilium, à une minuterie ou à eBPF demanderait de nouvelles mesures.

![Chronologies des 30 quarantaines historiques](analysis/p2/timeline.svg)

[Calcul et rapprochement brut](analysis/p2/recalculate.py) · [Par essai](analysis/p2/relative_ns.csv) · [Bornes et quantiles](analysis/p2/delays_s.json) · [Contrôles](analysis/p2/counterchecks.csv)

## 3. Autres contre-exemples conservés

- **P1/P4**. 66/100 résultats défavorables, dont 65 avec remplaçant Linux après l’état. Le cas B22 sigterm montre un Pod Running sans liaison Linux exploitable. Sur les 90 essais courts, 53 présences Linux après confirmation API et 23 après CRI ne constituent pas des réponses utiles. Les 12 censures globales sigterm restent des censures. Le couple admission et éviction doit être contrôlé séparément du réseau.
- **P3**. À 80 artefacts, 0/36 premières vagues exploitables complètes à dix secondes. Sur neuf blocs comparables, huit réconciliations au lieu d’une avancent la dernière confirmation de 5,865 s en médiane, mais la part confirmée à dix secondes recule de cinq points. Le coût augmente de 0,95 s CPU en médiane. Une optimisation de la seule fin de vague peut donc dégrader une échéance plus précoce.
- **P5**. À 180 GET/min, les bornes de l’effet apparié Adaptive moins Uniform vont de −0,936 à −0,405 s en High et de +0,505 à +1,035 s en Low. Quatorze des trente paires cumulent les deux effets certains. Le coût nominal à 120 échoue au rapprochement de la paire 120-24. Les réglages de fraîcheur diffèrent. Aucune supériorité globale ou équivalence ne se déduit de ces données.
- **Test de borne historique**. La conversion d’une période de 65 536 s vers uint16 produit zéro. Le test génératif panique au modulo. L’entrée maximale est maintenant exercée explicitement dans une copie avec calcul élargi. C’est une erreur de test, sans résultat de terrain à corriger.

[Sources, dénominateurs et incertitudes](analysis/other/README.md) · [Chiffres structurés](analysis/other/results.json) · [Régression arithmétique](regression/bound.patch)

## 4. Ce qui reste à établir

Le mécanisme API est partiellement confirmé. Le plafond de 1 s pour C, l’absence de trafic après activation, l’expiration sans démon, l’absence de remplacement, l’isolation des témoins, le surcoût CPU de 10 % et les taux de récupération restent **non testés sur kind**. Aucune différence A/B/C de terrain n’est estimable.

Trois risques méritent une attention prioritaire. Un cycle de lecture local d’une seconde plus les appels API peut déjà dépasser la cible. La confirmation d’une seconde d’absence est nécessairement plus tardive que le début de l’intervalle. Enfin, la lecture d’un renouvellement intermédiaire peut couper à tort une autorisation légitime. Conserver ces indisponibilités dans les résultats. Le filtrage Cilium peut également empêcher des paquets d’atteindre le point de comptage TRG. En cas d’observation insuffisante le verdict demeure indéterminé.

La première expérience utile est une calibration de l’attachement et de la continuité d’une connexion existante, avec témoin non protégé sous une même charge. Viennent ensuite les deux pilotes de chaque voie, puis les blocs si les contrôles sont satisfaits. L’agent et les observateurs n’ont pas encore subi de panne réelle. Une qualification multi-artefacts demanderait une extension distincte de la boucle mono-objet et une référence comparable. L’hôte WSL partagé limite la généralisation.

Références Git fixes · [campagne 2.5](https://github.com/ihsenalaya/trust-revocation-gap/tree/76c01618f5ec49505b9accba4ce3d8e60745bc19/experiments/trg-kind-watch-25-20261229/lecture) · [contre-audit](https://github.com/ihsenalaya/trust-revocation-gap/blob/124b336251f14b3e25f34b710d4a5b9691485df7/experiments/trg-contre-audit-20261229/lecture/AUDIT_FAIBLESSES_TRG_FR.md).
