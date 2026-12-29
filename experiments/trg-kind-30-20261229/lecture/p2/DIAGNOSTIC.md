# P2 · Ce qui se passe entre la création et les rejets

**Résultat du rejeu 2.5.** Dans les 30 quarantaines, la règle figure déjà dans le dépôt de l’agent local alors que l’endpoint de la cible conserve encore son identité initiale et une politique réalisée différente de la politique demandée. Des requêtes sur de nouveaux ports continuent de réussir dans cette fenêtre. Les premiers rejets portent l’identité suivante. Ce décalage entre import, état de l’endpoint et observation des paquets fournit une explication compatible avec les faits. L’instant de programmation du datapath et la contribution propre de chaque mécanisme restent inconnus.

Les résultats ci-dessous concernent exclusivement la [réanalyse de la livraison 2.5](diagnostic25.py). Le rejeu contrôle ses empreintes, reprend son vérificateur de liaison, rapproche les verdicts privés, conserve [43 tentatives](history/trials.csv) et vérifie 336 surveillances distinctes. Les deux pilotes sont exclus. L’essai 27 invalide reste visible avec sa reprise liée. Sur 40 unités principales, 30 quarantaines ont une attribution indirecte et 10 témoins sans révocation ont un verdict conforme. Le témoin, les deux auto-tests de santé et le retrait conditionnel à l’UID font partie du contrat. Aucune mesure 3.0 ne s’ajoute à ces résultats.

## Les requêtes qui passent encore

Chaque ligne compte des observations appariées. L’unité d’inférence reste l’essai dans son bloc.

| Population | Inter, 15 essais | Intra, 15 essais | Ensemble, 30 essais |
|---|---:|---:|---:|
| Succès HTTP après la borne haute de création / requêtes entièrement après cette borne | 981 / 3 497 | 1 237 / 3 442 | 2 218 / 6 939 |
| Succès démarrés après la fin du premier relevé qui établit l’import | 812 | 1 080 | 1 892 |
| Parmi eux, port inédit et paquet transmis portant l’identité initiale | 810 | 1 071 | 1 881 |
| Sondes attribuées / sondes en échec avec rejet compatible | 1 721 / 2 516 | 1 420 / 2 205 | 3 141 / 4 721 |

[Comptages par essai](history/counts.csv). Un port inédit est un port jamais observé auparavant vers cette cible dans le journal complet du client. Ce critère prudent retient 1 882 des 1 892 succès. Parmi ces 1 882, 1 881 sont associés à au moins un événement FORWARDED du bon endpoint portant l’ancienne identité, dans l’intervalle strict d’une seule requête réussie. La chaîne de vérification contrôle les adresses, noms et UID lorsqu’ils sont présents, le port, le nœud et le sens des rejets. L’export ne contient pas les drapeaux SYN de chaque paquet ni les tables de suivi des connexions. La réutilisation d’une session préexistante ne suffit pas à expliquer les succès sur ces ports nouveaux.

Sur les 30 essais, 2 064 requêtes réussissent après la fin du segment Kubernetes qui contient ADDED. Cette fin donne une borne de réception par l’observateur. Elle ne date pas la réception par l’agent Cilium. Aucun succès ultérieur au premier échec HTTP achevé ou au premier relevé entièrement admissible n’est observé avant la fin des 60 s.

## Ce que révèlent les instantanés

Les [419 instantanés principaux](history/samples.csv) incluent 329 lectures dans les quarantaines et 90 dans les témoins. Parmi les 210 lectures contenues entre création et début du retrait, soit 7 par quarantaine, les 210 montrent la règle avec le bon UID et les deux directions dans le dépôt. La révision du dépôt et celle de la politique réalisée concordent dans les 210 lectures. La révision numérique demandée n’est pas publiée séparément en 2.5. Les empreintes de spec et realized permettent de vérifier l’égalité de leur contenu.

| État de la cible | Lectures sur 210 | Interprétation |
|---|---:|---|
| Identité initiale, état non prêt, contenus différents, deux sens non activés simultanément | 72 | De 1 à 4 lectures par essai. Les 30 essais présentent ce décalage. |
| Nouvelle identité de l’endpoint, deux sens activés, CEP encore à l’identité initiale | 4 | Quatre essais distincts. Aucune réalisation créditée pour ces lectures. |
| Chaîne entièrement admissible | 134 | CEP, endpoint, Pod, agent, politique et identités concordent. |

Le numéro d’endpoint et l’identité du CEP client restent stables aux 419 lectures. Les quatre discordances CEP–endpoint peuvent aussi refléter les lectures séquentielles. Les 210 acquisitions de l’état local durent de 0,826 à 1,594 s. L’API [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) prévoit une application asynchrone sans date d’effet de filtrage fournie par l’API. Le [cycle de vie Cilium](https://docs.cilium.io/en/stable/security/policy/lifecycle/) distingue attente d’identité, attente de régénération, régénération avec programmation eBPF et état prêt. La projection 2.5 a conservé le booléen prêt. Il serait injustifié d’attribuer les 72 lectures à une seule étape ou de dater une écriture eBPF.

## Du premier rejet à la décision vérifiable

Le premier paquet compatible précède, dans chacun des 30 essais, la première lecture entièrement admissible. Son identité correspond dans les 30 cas à l’identité observée ensuite dans les réalisations validées du même endpoint. Ce rapprochement rétrospectif est diagnostique. Aucun de ces premiers paquets ne remplit l’encadrement requis par la version 2.5.

Sur 9 508 DROPPED de la fenêtre, 9 442 répondent aux contrôles de trajet, d’intervalle, de motif POLICY_DENIED et de correspondance unique avec une sonde en échec. Cela représente 4 721 sondes distinctes. Le contrat complet accepte 6 286 paquets à attribution indirecte avant dédoublonnage par sonde et crédits finaux. Il exige deux réalisations adjacentes identiques, une marge de 5 ms autour du paquet et une largeur extérieure maximale de 20 s. La confirmation garde cinq sondes consécutives associées à des événements distincts. Aucun des 9 508 rejets n’expose un UID direct admis. Le [schéma Hubble Flow et Policy](https://docs.cilium.io/en/stable/_api/v1/flow/README/) prévoit ingress_denied_by, les labels, le type et la révision. L’UID d’origine devrait être attesté sans ambiguïté par les données du paquet pour une attribution directe. Un nom, une révision ou l’UID trouvé dans le seul dépôt ne remplissent pas cette condition.

### Chronologie depuis la révocation

Chaque paire de nombres est la médiane des bornes inférieures et des bornes supérieures en secondes, sur 30/30 essais. L’origine t0 est l’intervalle du POST de révocation. Les repères des lectures désignent une observation bornée, sans interpoler la transition réelle entre deux lectures.

| Repère | Borne basse | Borne haute |
|---|---:|---:|
| Lecture de la révocation par le contrôleur | 1,951 | 1,959 |
| Décision | 1,951 | 1,960 |
| Modification du label | 2,055 | 2,080 |
| Création API | 2,076 | 2,096 |
| Fin du segment de veille contenant ADDED | 3,372 | 3,382 |
| Première lecture montrant l’import | 3,864 | 4,840 |
| Dernier succès HTTP | 21,966 | 21,979 |
| Premier rejet compatible | 22,214 | 22,227 |
| Premier échec HTTP achevé | 22,394 | 22,407 |
| Cinquième échec HTTP de la série | 23,394 | 23,407 |
| Première observation des deux sens actifs et de l’identité modifiée | 24,847 | 25,774 |
| Première réalisation complètement liée au CEP | 28,784 | 29,687 |
| Premier rejet attribué | 29,793 | 29,802 |
| Première sonde attribuée achevée | 29,973 | 29,982 |
| Cinquième rejet de la série attribuée | 30,794 | 30,802 |
| Cinquième sonde de cette série achevée | 30,974 | 30,983 |
| Fin du dernier encadrement nécessaire aux cinq rejets | 38,088 | 38,101 |
| Fin des lectures Hubble nécessaires à cette série | 38,620 | 38,629 |
| Retrait API avec préconditions | 60,064 | 60,340 |
| Premier succès réel de retour de la cible | 60,640 | 60,653 |
| Cinquième succès de retour de la cible | 61,640 | 61,653 |
| Fin de jointure des huit surveillances | 80,313 | 80,322 |
| Disponibilité de la preuve globale, enveloppe extérieure | 80,313 | 86,387 |
| Production effective du verdict natif, enveloppe extérieure | 80,313 | 86,387 |

[Intervalles individuels](history/intervals.csv) · [Médianes, extrêmes et IC par placement](history/timing.csv). L’enveloppe commune aux deux derniers jalons exprime une limite d’identification. La jointure précède la validation complète et le calcul du verdict, qui précèdent tous deux la fin journalisée. La référence locale de la tentative est établie après son début journalisé, donc la durée totale de la tentative moins la borne basse locale de t0 donne une borne supérieure prudente. Les deux dates exactes et leur différence restent inconnues. L’heure de fin des lectures Hubble ne prouve pas que le lot complet de journaux HTTP soit déjà disponible.

Les écarts sont calculés dans chaque essai avant agrégation. Le délai décision–création a des médianes de bornes de 0,126 à 0,135 s. Entre création et premier échec HTTP, elles atteignent 19,985 à 19,999 s, contre 14,223 à 14,232 en inter et 21,710 à 21,718 en intra. L’IC descriptif à 95 % de la médiane des milieux dans l’ensemble est de 15,404 à 23,139 s. L’écart médian entre le premier rejet compatible et le premier rejet attribué est de 6,250 s, avec un IC de 3,750 à 7,375 s. Le temps médian supplémentaire entre la cinquième sonde attribuée et la fin des lectures associées est de 7,759 s. La récupération effective après retrait prend 0,313 à 0,581 s pour une réponse et 1,313 à 1,580 s pour cinq.

La réanalyse utilise 10 000 tirages de dix blocs entiers avec remise et la graine 20261229. Les IC percentiles portent sur les milieux des intervalles, sans IC pour les deux enveloppes finales. Le jeu reste petit et un seul worker portait toutes les cibles. Les différences de placement et de cadence ne permettent pas d’isoler un effet causal. La [variante prévue](PLAN.md) sépare les horodatages manquants et inverse les rôles.
