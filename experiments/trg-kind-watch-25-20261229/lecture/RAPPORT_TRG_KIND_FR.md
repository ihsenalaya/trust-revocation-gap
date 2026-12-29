# TRG sur kind · Continuité des observations P2

**P2 · 40/40 unités documentées, 2/2 pilotes qualifiés, 420/420 unités principales.** Les contrôles supplémentaires restent à 39/39. Qualifications cumulées — 16/16. Tentatives ouvertes au dernier contrôle — 0. **Fermeture refusée au code 1.** Le contrôle retrouve 12/14 UID de Pods système. Les objets miroirs de kube-apiserver et d’etcd ont changé d’UID avant la phase 2.5. Le cluster est conservé. Les 1043 fichiers de la sauvegarde finale ont été vérifiés. [Reçu du refus](checks/fermeture-refusee.json).

[État](STATUS.md) · [Validation](VALIDATION.md) · [Contrat](CONTRATS.md) · [Rejeu](REJEU.md) · [Matrice](bilan/coverage.csv) · [Manquants](bilan/missing.csv)

## Point de départ et attribution

Le dossier 2.4 conserve les 380 résultats historiques, dont P1 10/10, P3 160/160, P4 90/90 et P5 120/120. Les deux tentatives antérieures à 2.4 restent respectivement invalide et défavorable. Le pilote de 2.4 reste lui aussi défavorable. Il a perdu la joignabilité avec 160 expirations sur 239 requêtes, 322 rejets Hubble, 242 correspondances candidates et une restauration des quatre flux. Les lectures de NetworkPolicy et d’ArtifactTrustAssessment se terminent 9,353215 et 3,070573 ms avant la borne commune. Aucune attribution causale n’est retenue. [Archive d’origine](reference/controle-trg-kind-cilium-24.zip).

La version 2.5 fixe la borne commune avant le signal de fin et exige un segment normal supplémentaire sur chaque flux, à partir de la dernière version de ressource. L’agent attend la fin des écritures et des tâches avant le rejeu. Les numéros de séquence, versions opaques, événements, bornes et empreintes des huit flux sont contrôlés de nouveau à partir des fichiers. [Correctif de collecte](diff/acquisition.patch).

L’origine de la règle est établie par le POST, son UID et sa version, les deux directions importées depuis cette même règle, la politique réalisée et deux échantillons adjacents. La liaison Pod, propriétaire du CiliumEndpoint, rattachement CNI et agent du bon nœud est contrôlée séparément. Chaque rejet doit correspondre au tuple et à l’intervalle de la sonde. Une série attribuée exige cinq observations consécutives associées à des événements distincts. L’identifiant d’origine fourni par le dépôt Cilium ne devient jamais un UID direct dans Hubble.

## Validation préalable sur objets actifs

Le premier diagnostic D01 est refusé. Les 139/139 réponses sont correctes, mais aucune ne précède la première règle. D02 a attendu cinq réponses valides avant chaque création. Les 169/169 requêtes ont réussi. L’arrêt après écriture et l’arrêt pendant la persistance ont tous deux donné 8/8 surveillances conformes, avec une marge minimale de 4,003 s. Une rupture provoquée sur le seul client NetworkPolicy a été rejetée, avec sept autres flux conformes. Les politiques inertes ne sélectionnaient aucun Pod. [D01](export/d01/resume.json) · [D02](export/d02/signaux.csv) · [Surveillances](export/d02/flux.csv).

Le contrôle TRG inter-nœuds distinct donne POLICY_BLOCK_OBSERVED. Il associe 91 sondes à des rejets, avec cinq appariements consécutifs décisifs, une attribution indirecte et quatre flux restaurés. Les huit surveillances couvrent la borne. Les 21 contrôles du contrat d’identité et d’attribution sont satisfaits. Les contrôles et les pilotes ne sont jamais des unités de la matrice. [Preuve du contrôle](export/instrument/synthese/links.csv) · [Contrôles négatifs et positifs](export/instrument/control.json).

## Horloges et admissions

| Phase | Amplitude (ms) | Admission | Code du lanceur |
|---|---:|---|---:|
| Instrument 1 | 0,028193 | oui | 0 |
| Acquisition 1 | 0,075943 | oui | 1 |
| Acquisition 2 | 0,053110 | oui | 0 |

Chaque admission exige 481 lectures à 250 ms pendant 120 s et une amplitude maximale de 5 ms. Le contrôle par tentative reste indépendant. La marge de fin de surveillance ne bénéficie d’aucune tolérance. [Sessions](bilan/sessions.csv).

| Pilote 2.5 | Placement | Verdict | Attribution | Restauration ou transmissions | Horloge (ms) |
|---|---|---|---|---|---:|
| 01 | inter | ok · POLICY_BLOCK_OBSERVED | indirect_attributed | 4/4 | 0,041508 |
| 04 | intra | ok · CONTROL_OK | not_applicable | 212 appariées, 0 rejets | 0,034075 |

## Matrice principale

L’essai inter-nœuds 27 du bloc 7 a été interrompu après le retrait de la règle. Une ligne reçue par `p2_live.logs.read` n’a pas pu être décodée. Le corps fautif n’a pas été conservé. Sa cause précise et le rôle concerné sont inconnus. Le journal enregistre la révocation, la lecture après exposition, le retrait et le signal de fin. Aucun des trois journaux de sondes, aucune preuve de jointure complète et aucun verdict final ne sont disponibles. Le premier passage reste invalide, sans estimation d’efficacité ou de restauration. Le registre conserve le lien explicite de reprise après sauvegarde, relecture des 28 résultats antérieurs et nouvelle admission d’horloge. [Incident](checks/incident-27.json) · [Orchestration de reprise](diff/reprise.patch).

| Placement | Bras | Couverts | Favorables | Défavorables | Censures | Invalides | Reprises |
|---|---|---:|---:|---:|---:|---:|---:|
| intra | Quarantaine | 15/15 | 15 | 0 | 0 | 0 | 0 |
| inter | Quarantaine | 15/15 | 15 | 0 | 0 | 1 | 1 |
| intra | Témoin | 5/5 | 5 | 0 | 0 | 0 | 0 |
| inter | Témoin | 5/5 | 5 | 0 | 0 | 0 | 0 |

![Matrice par bloc](bilan/matrice.svg)

Seuls les créneaux P2 explicitement vides en 2.4 sont éligibles. La jointure exige le même identifiant logique, le même ordre, bloc, bras et placement. Le cumul juxtapose des types d’unités distincts et mesure l’avancement opérationnel. Les issues défavorables et les censures sont terminales. Les invalidités sont comptées par tentative. [Registre](bilan/attempts.csv) · [Bras](bilan/bras.csv).

| Placement | Perte stable | Attribution directe | Attribution indirecte | Indéterminée | Restauration | Témoin conforme |
|---|---:|---:|---:|---:|---:|---:|
| inter | 15/15 | 0/15 | 15/15 | 0/15 | 15/15 | 5/5 |
| intra | 15/15 | 0/15 | 15/15 | 0/15 | 15/15 | 5/5 |

Les cinq premières colonnes de résultats ont pour dénominateur les quarantaines documentées du placement. Les témoins sont analysés sans révocation. Un tiret indique un dénominateur nul. [Résultats détaillés](export/acquisition/synthese/P2.md) · [Sondes](export/acquisition/synthese/flows.csv) · [Événements](export/acquisition/synthese/links.csv).

Sur les 42 observations d’acquisition avec verdict, pilotes inclus, les 336 surveillances ont une marge minimale de 4,025 s après la borne commune. [Preuve par flux](export/acquisition/veilles.csv).

![Marges par ressource](bilan/marges.svg)

## Comportement des quatre flux

| Placement | Bras | Essais | Expirations cible / requêtes | Autres erreurs cible | Succès des trois autres flux |
|---|---|---:|---:|---:|---:|
| inter | Quarantaine | 15 | 2516/3590 | 0 | 10797/10797 |
| inter | Témoin | 5 | 0/1200 | 0 | 3600/3600 |
| intra | Quarantaine | 15 | 2205/3586 | 0 | 10799/10799 |
| intra | Témoin | 5 | 0/1200 | 0 | 3600/3600 |

Sur les 60 s d’exposition, 160/160 flux satisfont la couverture attendue. Les 38372 requêtes incluent 0 erreurs de sonde. Les expirations restent des observations HTTP. Seule la chaîne de preuve indépendante permet l’attribution. Le maximum d’amplitude d’horloge est de 0,280647 ms sur 40/40 essais.

La médiane du temps CPU cumulé des quatre fils de sondage est de 1,026 s par essai sur 40/40 essais. Elle exclut le temps d’attente réseau et le coût des autres processus. Ces comptages ne traitent pas les requêtes comme des répétitions indépendantes. [Détail par essai](bilan/sondes.csv).

## Délais des quarantaines et incertitude

| Depuis t0 | Observés | Médiane des bornes (s) | IC descriptif à 95 % (s) |
|---|---:|---:|---:|
| Création API | 30/30 | 2,076 à 2,096 | 1,780 à 2,424 |
| Première perte | 30/30 | 22,394 à 22,407 | 16,263 à 25,694 |
| Cinquième perte | 30/30 | 23,394 à 23,407 | 17,263 à 26,694 |
| Premier paquet attribué | 30/30 | 29,793 à 29,802 | 21,420 à 30,642 |
| Première sonde attribuée | 30/30 | 29,973 à 29,982 | 21,600 à 30,822 |
| Cinquième sonde attribuée | 30/30 | 30,974 à 30,983 | 22,600 à 31,823 |
| Retrait | 30/30 | 60,064 à 60,340 | 60,195 à 60,213 |
| Retour cible | 30/30 | 61,640 à 61,653 | 61,625 à 61,693 |

La médiane des bornes décrit l’incertitude temporelle conditionnelle aux observations disponibles. La réanalyse descriptive utilise les milieux des intervalles et 10 000 tirages de blocs entiers, graine 20261227. Un IC percentile est donné seulement avec les dix blocs et toutes les valeurs documentées pour le critère. Les transitions exactes du datapath restent inconnues entre échantillons. Les sondes ne constituent pas des répétitions indépendantes. [Estimations par placement](bilan/delais.csv) · [Chronologie](export/acquisition/synthese/timeline.csv).

Sur les 15 quarantaines de chaque placement, la cinquième sonde attribuée est confirmée avec une médiane bornée de 22,326 à 22,334 s en inter-nœuds et de 31,524 à 31,538 s en intra-nœud depuis t0. Le délai inclut l’attente de preuves de réalisation compatibles. L’écart descriptif ne permet pas d’isoler une cause liée au placement. Une perte HTTP peut être visible avant toute série attribuable.

## Portée

Une perte de joignabilité avec restauration peut rester sans attribution. Le nombre de résultats acquis et la qualité de l’effet sont distincts. La portée est limitée aux deux workers kind du même hôte WSL2 avec Cilium/Hubble 1.20.6. Aucune extrapolation à des nœuds physiques indépendants.
