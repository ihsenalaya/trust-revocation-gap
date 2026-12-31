# Continuité TCP après réautorisation sur AKS

**Sur les deux nœuds, la version 393 a servi dans les 180 ms toutes les opérations commencées après la réouverture effective de la carte.** Dès la décision du contrôleur, 19 opérations rapides sur 944 dépassent encore cette limite. Le verdict TCP global reste donc défavorable sur les deux nœuds. Ce résultat porte sur le routage de sondes coopératives disposant de deux connexions persistantes. Il ne démontre ni une reprise immédiate de la connexion initiale ni une garantie générale de continuité.

## Mesures

Six tentatives AKS, toutes exploitables. Une par nœud et par modification, dans l'ordre A391a, B391a, A392a, B392a, A393a, B393a. Une révocation et une réautorisation par tentative, pendant 10 secondes de trafic. Aucun nouvel essai du plan principal. Les numérateurs sont les réponses dans le délai. Les dénominateurs sont les opérations lancées, sans exclusion de bord. Les fenêtres depuis la décision et depuis la borne haute d'activation se chevauchent.

| Version | Après carte, 250 ms | Après carte, 20 ms | Dès décision, 250 ms | Dès décision, 20 ms |
|---|---:|---:|---:|---:|
| [383, référence](../regrant38/results.csv) | 139/144 | 877/902 | 139/148 | 893/948 |
| [391, deuxième connexion](PLAN.md) | 136/136 | 886/888 | 136/144 | 902/940 |
| [392, attente bornée](PLAN392.md) | 140/140 | 900/902 | 140/144 | 916/948 |
| [393, avis dès relecture](PLAN393.md) | 144/144 | 908/908 | 144/144 | 925/944 |

La cadence principale comprend quatre flux ciblés, neufs et persistants, client vers cible et cible vers témoin. La cadence rapide comprend deux flux persistants ciblés. Le nombre d'offres est fixé avant l'essai. Leur position par rapport aux événements réels détermine les dénominateurs. Chaque ligne agrège deux exécutions. Les requêtes d'un essai ne sont pas indépendantes.

| Essai | Décision → carte, ms | Carte → avis traité, ms | Après carte, 250 ms | Après carte, 20 ms | Dépassements à 20 ms dès décision |
|---|---:|---:|---:|---:|---:|
| A391a | 291,376 | 13,156 | 68/68 | 439/440 | 21/468 |
| B391a | 235,911 | 14,095 | 68/68 | 447/448 | 17/472 |
| A392a | 197,883 | 49,822 | 72/72 | 452/454 | 14/474 |
| B392a | 250,098 | 27,641 | 68/68 | 448/448 | 18/474 |
| A393a | 161,241 | 0,778 | 72/72 | 456/456 | 7/472 |
| B393a | 212,546 | 0,726 | 72/72 | 452/452 | 12/472 |

La première colonne temporelle donne la borne haute. Les intervalles finaux sont [161,234 – 161,241] ms et [212,539 – 212,546] ms après arrondi. L'objectif de 200 ms est atteint sur A seulement. La variation de la latence du contrôleur ne peut pas être imputée au changement du client.

## Ce qui a changé

1. **391.** Sur 383, les cinq dépassements principaux après carte concernent le client vers la cible en TCP persistant. En 391, lors de la bascule de ce flux, chaque primaire a dix réponses en attente et au moins 990 octets en file. Le client réserve une deuxième connexion dès le début, attend un avis signé lié au retrait puis à la nouvelle génération, et n'y envoie que les opérations suivantes. La primaire reste ouverte et lue en continu. Le client y revient quand les réponses ont été lues et les compteurs d'envoi, de données non acquittées et de données non transmises sont nuls. Aucun rejeu. Une opération rapide par nœud part encore sur la primaire entre l'activation et la prise en compte de l'avis.
2. **392.** Si une réponse a déjà expiré, le client peut attendre l'avis jusqu'au créneau prévu + 16 ms. Cette attente est incluse dans les 180 ms. Deux opérations rapides sur A restent hors délai après activation. Sur B, elles sont toutes ponctuelles. La notification attendait sur le chemin d'écriture du rapport signé. Les traces ne permettent pas d'attribuer toute l'attente au disque.
3. **393.** Dès que la carte a été relue et que la liaison à la décision signée est vérifiée, l'agent signe et émet l'avis de routage avant de persister son rapport final. Cet avis ne crée aucun droit. Les contrôles de génération et de fraîcheur, le filtre et les trois rapports exigés sont conservés. Une panne entre avis et persistance pourrait laisser une preuve incomplète. La continuité ne serait alors pas certifiée.

En 393, la réserve du flux principal a servi **6/6** offres puis la primaire **30/30** après retour. À 20 ms, ce sont **46/46** puis **409/409**. Le temps de première réponse ponctuelle de chacun des quatre flux principaux, résumé par le plus lent avec la marge historique de 5 ms, passe de 998,743 à 242,292 ms sur A et de 892,355 à 237,496 ms sur B depuis la décision. Le premier écho d'une offre principale **après retour sur la primaire** arrive à 991,812 et 984,993 ms. Le service peut donc reprendre sur la réserve pendant que la primaire se vide. Les deux voies n'offrent aucune garantie générale d'ordre global entre opérations applicatives.

## Limites et contre-exemples

- Les [19 dépassements de 393](timeouts.csv) commencent et sont écrits avant la réactivation. Les 17 opérations client vers cible et les 2 opérations cible vers témoin finissent par recevoir leur réponse. Les latences vont de 183,647 à 643,624 ms. Le premier paquet envoyé après la décision n'est donc pas toujours servi à temps. Aucune offre rapide n'est tombée dans les courts intervalles carte → avis de 393 sur le flux modifié.
- Sur 393, 68/68 opérations principales et 414/414 rapides dont la fenêtre entière est dans le refus ont expiré. Aucune lecture, connexion ou réponse ciblée observée pendant le refus confirmé, même sans marge. Les témoins réussissent 320/320 et 1 000/1 000. Après réouverture, 36 messages principaux et 451 rapides écrits entièrement sous refus ont été lus tardivement. Une lecture réseau n'atteste aucune exécution métier. La vérification applicative de génération reste nécessaire.
- Un seul passage par variante et par nœud, ordre fixe, un seul nœud à la fois, sans mesure de coût CPU dédiée. Le cluster privé et ses namespaces conservent leurs identités, mais les deux UID de nœud et démarrages ont changé entre 383 et 391. Les repères A et B désignent des positions dans le pool. Les différences avec 383 sont descriptives. Les deux nœuds de 391 à 393 ont été vérifiés à chaque action, Linux 6.8.0-1077-azure et containerd 2.3.7-6.
- Le retrait de politique et eBPF sont combinés. L'observateur voit le cgroup sans attachement, puis les programmes, puis le détachement. L'agent ne peut pas interroger directement les deux liens par ID. Leur destruction globale n'est pas certifiée. Les six nettoyages vérifient les objets temporaires. Les ressources antérieures n'ont pas été modifiées.

## Preuves

[Résultats et bornes](results.csv) · [Flux](flows.csv) · [Comparaison](comparison.csv) · [Routage et files TCP](routes.csv) · [Réponses hors délai](timeouts.csv) · [Livraisons différées](delayed.csv) · [Traces pseudonymisées](proof/) · [Rejeu et reconstruction](REJEU.md) · [Sauvegardes et arrêt AKS](receipt.json) · [Empreintes](SHA256SUMS).

Les CSV distinguent les compteurs stricts et ceux avec marge de 5 ms. Dans `timeouts.csv`, les instants sont relatifs à la décision, les latences à l'offre. Les journaux privés ont été relus avant export et les résultats comparés au recalcul pseudonymisé. Les deux copies privées de l'archive ont été relues et leur empreinte contrôlée.
