# Résultats TRG 3.1 dans Azure · Q1 et pilote TCP

## Verdict du point de contrôle

**Q1 et P2A02 ont exercé la révocation signée sur AKS hors des séries comparatives. P2A01 a été interrompu avant décision.** Le [registre](coverage.csv) sépare 898 positions du plan initial et 34 de la [comparaison Kyverno](KYVERNO_TRG_COMPARISON_FR.md). Les mesures 2.5 restent dans leur environnement d’acquisition. Ni le succès de huit builds, ni une régression logicielle réussie ne compte comme unité. Voir [état détaillé](STATUS.md), [plan](PROTOCOL_AKS.md) et [écarts avec kind](ECARTS_KIND_AKS.md).

| Question | Numérateur et dénominateur de terrain | Résultat et incertitude |
|---|---|---|
| Révocation et dernière exécution | 0/10 suivis et 0/90 courts, 0/72 comparaisons d'éviction | Disparition Linux, dernière activité et refus de remplacement indéterminés |
| Protection effective | 0/40 HTTP et 0/72 comparaisons TCP | T0–T4 et maintien des sessions non mesurés. Pas de preuve d'effet eBPF |
| Charge et classes | 0/160 vagues et 0/120 bras | Débit, saturation, coût par classe et équité non mesurés |
| Fiabilité et surcharge | 0/162 positions de panne et 0/9 de coût | Délai de reprise et surcoût CPU relatif inconnus |
| Bascule | 0/20 bascules chaudes, 0/2 froides et 0/16 comparaisons nominales Kyverno | Aucune session ni transaction chronométrée. Aucune affirmation de continuité |

Le tableau isole les questions. Les témoins supplémentaires et qualifications figurent dans le registre. Il n'existe aucun bloc apparié admissible, donc aucun effet ni intervalle statistique à publier.

## Essais techniques réellement effectués

1. Azure Linux dans Azure Container Instances (ACI) a permis de relire les 26 objets sources de planification et de contrôler les deux copies. Les [tests du stockage](STORAGE_AUDIT.md) emploient des données synthétiques. Les sources Git et leur ascendance sont référencées dans [l'avenant](plans/AVENANT.md).
2. Les tâches ACR ont produit le contrôleur multi-artefacts, l'admission, l'agent et le collecteur ainsi que quatre composants de bascule. [Les huit configurations et leurs empreintes](ENVIRONMENT.lock.json) distinguent images, couches, signature et exécution. Les quatre dernières ont été relues par un processus séparé dans Azure, y compris les commandes distinctes du contrôleur et du filtre de décision.
3. [Le second job de lecture](evidence/blue-preflight.json) rapporte neuf tests de qualification réussis, une amplitude UTC moins monotone de 179 087 ns et 481 observations sur 120 000 153 226 ns dans ce job. Il reste à borner le décalage entre les deux nœuds, indépendamment de leur dérive.
4. La CLI Kyverno a accepté la référence de test correcte et rejeté les deux cas négatifs du contrôle de liaison. La signature Cosign, la remédiation sur Pods existants, le contrôle d'accès au webhook et le chemin de décision réel sont hors de ce test. [Cas historique](INGRESSNIGHTMARE_FR.md).
5. Une Logic App distincte de la charge s'est déclenchée toutes les cinq minutes après perte volontaire de progression sur un groupe ACI. Sur quatre interventions, trois contrôles ont laissé le groupe fonctionner jusqu'au seuil. Le quatrième a envoyé l'arrêt. Entre le dernier progrès et la demande, 1 176 s se sont écoulées. L'état Stopped a été confirmé 16 s après la demande. [Reçu du test](evidence/stop-test.json). Les arrêts et reprises d'AKS sont désormais documentés dans [STATUS](STATUS.md).

6. La [qualification de signature](evidence/signatures.json) sur trois images de test approuve la clé prévue et rejette l’autre clé et l’absence de signature. Les trois tâches antérieures ayant rejeté le témoin positif sont conservées. Le profil de clé éphémère ne teste pas l’inclusion dans un journal de transparence.
7. Le [générateur HTTPS](INGRESSNIGHTMARE_FR.md) a exécuté 340 s de fenêtres de contrôle dans une tâche Azure séparée. Les 440 requêtes principales pendant la bascule ont abouti dès la première tentative, avec quatre connexions réutilisées. Le témoin fautif volontaire a été détecté dans le contrôle distinct. Aucune mesure sur les instances réelles d'Ingress.
8. Le [contrôle de campagne](evidence/gate-02.json) a refusé la voie qui utilise le backend Terraform partagé. Le rejeu a confirmé ce résultat sur les deux comptes. Un [exercice de puissance uniquement](terraform/powercheck/README.md) a ensuite été lancé sur un vrai AKS privé. Il est indépendant du backend Blob, sans Run Command ni autorisation de collecte. La [preuve d'ouverture](evidence/aks-create.json) contient les horodatages de création et les paramètres vérifiés.

## P2A02 du 30 décembre 2026 · échec de récupération des sessions persistantes

**Verdict FAIL confirmé par deux lectures.** La décision de retrait et le rétablissement de la politique sont démontrés. Le service répond de nouveau sur les connexions neuves. Sur les deux connexions conservées ouvertes, aucune réponse n'a été validée dans la fenêtre de retour. Le résultat est défavorable, recevable pour ce pilote de service et terminal. Il ne valide aucun bras historique ou A/B/C.

[CSV détaillé](runs/p2a02-20261230/P2_TCP_20261230.csv) · [Collecteur](runs/p2a02-20261230/collector.json) · [Calcul indépendant](runs/p2a02-20261230/independent.json) · [Réceptions applicatives](runs/p2a02-20261230/windows.json) · [Déploiement et arrêt](runs/p2a02-20261230/azure.json) · [Contrat avant acquisition](p2first/PROTOCOL.md).

P2A02 reprend uniquement [l’interruption avant mesure de P2A01](runs/p2a01-20261230/invalid.json). Le [correctif](p2first/retry/AMENDMENT.md) aligne les chemins du répertoire d'écriture. La révision mesurée est `3d1b39af5c63b9e6dff7c533bde7ec1eb4ae83fb`. Le moteur Go vérifie des preuves de laboratoire Ed25519 pour le digest cible et évalue quatre états TRUSTED, un REVOKED avec action de quarantaine, puis un nouveau TRUSTED. L'action adaptée retire puis rétablit les deux autorisations TCP 8080 sur le même UID de NetworkPolicy. Onze relectures sous restriction. Durée entre mutations de 60,482 à 60,575 s. La preuve concerne l'évaluation locale et l'effet de service. Ni le temps de programmation du datapath ni une attribution eBPF ne sont mesurés.

### Succès dans chaque fenêtre

| Sens et connexion | Référence | Décision → nouvelle confiance | PATCH → nouvelle confiance | PATCH → restauration | Dans les 15 s après retour | Total |
|---|---:|---:|---:|---:|---:|---:|
| Client vers cible, neuve | 40/40 | 1/241 | 0/240 | 0/241 | 60/60 | 138/380 |
| Client vers cible, conservée | 40/40 | 1/241 | 0/240 | 0/241 | 0/59 | 42/380 |
| Cible vers client, neuve | 40/40 | 1/241 | 0/240 | 0/241 | 60/60 | 138/380 |
| Cible vers client, conservée | 40/40 | 1/241 | 0/240 | 0/241 | 0/59 | 42/380 |
| Témoin, quatre flux réunis | 160/160 | 968/968 | 964/964 | 968/968 | 240/240 | 1 520/1 520 |

Chaque colonne de temps exige un échange complètement inclus. Les fenêtres se chevauchent. Un timeout de 180 ms peut franchir la borne finale des 15 s, ce qui explique 59 observations au lieu de 60. Les 3 040 créneaux restent comptés sur 95 s, dont 2 560 sur les 80 s principales. Il n'y a pas de trou de cadence signalé. Classement des échanges partant de la cible ou du témoin par UTC descriptif uniquement. Les lectures de dérive ne bornent pas le décalage entre machines.

### Chronologie sur le domaine monotone du client

Les bornes contiennent la durée des lectures. Les quatre séries de 481 puis 601 points respectent 5 ms, avec une amplitude maximale de 26 861 ns. Aucun intervalle de confiance entre répétitions n'est calculable sur un pilote unique.

| Événement entrant | Neuve | Conservée |
|---|---:|---:|
| Dernière réponse depuis la décision | 215,832–251,480 ms, n° 329 | 214,654–250,303 ms, n° 330 |
| Première expiration de la série de cinq, départ depuis la décision | 464,395–500,044 ms | 464,467–500,115 ms |
| Même départ depuis la mutation de politique | 185,047–216,749 ms | 185,119–216,820 ms |
| Confirmation à la cinquième fin depuis la décision | 1,644–1,681 s | 1,644–1,681 s |
| Première réponse depuis la restauration | 144,711–204,898 ms | Non observée |
| Cinq réponses depuis la restauration | 1,145–1,206 s | Non observées |

Les réponses 329 et 330 précèdent la mutation de la règle d'au moins 31,815 et 32,992 ms, respectivement, par différence directe sur la même horloge. Le PATCH est borné entre 247,648 et 314,995 ms de la décision. Les bornes extrêmes des colonnes n'ont pas à être soustraites entre elles. Le début de la séquence de refus mesure le départ des sondes qui expirent. La confirmation ultérieure est distincte.

### Où les échanges s'arrêtent

Les 482 expirations sur connexion neuve sous politique surviennent en connexion. Sur les sessions persistantes, les 482 appels d'envoi ont rendu la main, puis la lecture a expiré. Sur les deux récepteurs, aucune réception applicative portant ces identifiants n'est retrouvée, même tardivement dans la trace. Les deux sockets n'ont jamais été rouverts. L'absence de réponse sur la session initiale ne donne ni l'état interne de TCP, ni la cause exacte, ni la preuve d'une perte définitive. Il faudrait des relevés indépendants de retransmission et des verdicts du chemin de données pour attribuer la cause. Q1 autorisait une reconnexion après expiration. Ses résultats de récupération et ceux de P2A02 ne se contredisent donc pas.

Pour la lecture opérationnelle, le retour d'une NetworkPolicy à sa spécification initiale ne prouve pas le retour des sessions existantes. Vérifier séparément la disponibilité des nouvelles connexions et le retour des échanges sur les sockets conservés. Une reconnexion explicite constituerait un scénario distinct. Aucune nouvelle tentative n'a remplacé ce résultat.

## Accès au pilote avec opérateur

Le [premier essai interrompu](runs/p2a01-20261230/invalid.json) et le [second essai](runs/p2a02-20261230/collector.json) ont observé la découverte Kubernetes en lecture seule. `GET /apis` retourne HTTP 200. Le groupe `trust.trustgap.io` n'y figure pas. Le client ne tente donc pas de lire son chemin de version. Ce constat est distinct d'une erreur 403 ou d'un échec du serveur. L'API Cilium annonce les ressources CNP, CCNP et CiliumEndpoint. L'accès aux verdicts de trafic reste à prouver séparément.

[Flux, contexte privé et inventaire](runs/p2a02-20261230/azure.json) indiquent quatre configurations actives limitées à leur namespace, aucun contexte local correspondant à l'API privée et Run Command désactivé. L'adaptateur signé s'arrête aux objets nommés du banc. La [portée configurée de Flux](https://learn.microsoft.com/en-us/azure/azure-arc/kubernetes/tutorial-use-gitops-flux2) ne permet pas de publier la [définition globale d'une ressource personnalisée](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/). Aucune ouverture de l'API ni extension générale des droits.

L’étape externe immédiate consiste à faire installer sur la cible privée, par un opérateur déjà habilité, uniquement la [CRD ArtifactTrustAssessment épinglée](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/operator/config/crd/bases/trust.trustgap.io_artifacttrustassessments.yaml) dont la SHA-256 est `47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe`. L'attestation de cette installation permettra de vérifier sa découverte et les droits locaux spécifiques avant le premier bras avec objet persistant. Elle ne qualifie ni l'admission ni les capteurs de nœuds. Les exécutions P3 et P5 avec [ordonnanceur multi-artefacts](multitrust/fleet/plan.go) exigent aussi les espaces distincts prévus par leur propre contrat.

## Q1 du 30 décembre 2026

[CSV de mesure](runs/q1-20261230/Q1_20261230.csv) · [Bordures des fenêtres](runs/q1-20261230/edges.json) · [Rejeu indépendant](runs/q1-20261230/independent.json) · [Réconciliation Azure](runs/q1-20261230/azure.json) · [Arrêt](evidence/aks-restart-08.json).

Un retrait signé de génération 9 entre huit évaluations TRUSTED et une réautorisation de génération 10. Les dix signatures ont été vérifiées par le moteur Go et par OpenSSL sur les deux copies concordantes. Le contrôle a relu 19 segments et 5 278 événements. Les quatre processus ont chacun fourni 481 lectures à 250 ms puis 601. L’amplitude maximale sur l’union est de 4 207 ns. Les durées ci-dessous utilisent l’horloge commune du collecteur et du client. L’instant de décision est borné par un intervalle de 25,669 ms et le PATCH par 52,245 ms. Les bornes temporelles ne constituent pas des intervalles de confiance.

| Mesure | Nouvelles connexions | Session initiale puis reconnexions |
|---|---:|---:|
| Succès avant changement, fenêtre de référence | 122/122 | 122/122 |
| Succès entièrement entre la décision et la réautorisation | 1/241 | 1/241 |
| Dernière réponse après décision, avant la réautorisation | 203,415–229,085 ms | 199,717–225,386 ms |
| Succès après PATCH et avant réautorisation | 0/240 | 0/240 |
| Succès dans les 60 s après la relecture | 0/239 | 0/239 |
| Début de la première séquence admissible depuis la décision | 699,471–725,141 ms | 699,457–725,127 ms |
| Même début depuis le PATCH | 411,414–463,659 ms | 411,400–463,645 ms |
| Confirmation depuis la décision | 1,880–1,905 s | 1,880–1,905 s |
| Première réponse de la séquence de récupération depuis le PATCH de retour | 150,655–190,907 ms | 141,043–181,294 ms |
| Témoin, fenêtre entière | 520/520 | 520/520 |

Les lignes 489 et 491 ont réussi après la décision, avant le PATCH, borné à 235,812–313,726 ms de la décision. Les observations 493 et 495, démarrées après le PATCH mais avant la fenêtre complète de relecture, expliquent l’écart entre 240 et 239. La 493 a expiré en connexion et la 495 attendait la réponse sur la session initiale. La sonde a alors fermé cette socket. Tous les essais suivants vers cette cible ont nécessité une reconnexion. La perte puis le retour du service sont observés. La survie du même socket durant toute la quarantaine n’est pas évaluée dans Q1.

Les 2 080 créneaux ont des résultats. Les fenêtres débutant avant la réautorisation excluent les échanges à cheval sur celle-ci. Le journal de 130 s inclut aussi le retour. Le verdict porte sur une unité avec adaptation de l’action par sélecteur. Aucun verdict noyau attribué, aucune généralisation à une nouvelle exécution. Le critère de 1 s des quatre flux cibles en C reste distinct. Voir le [contrat Q1](first/PROTOCOL.md).
