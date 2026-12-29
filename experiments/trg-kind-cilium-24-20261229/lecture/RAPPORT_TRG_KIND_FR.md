# TRG sur kind · Résultats complémentaires P2

**Acquisition partielle · 0/40 unités P2, 0/2 pilotes qualifiés, 380/420 unités principales.** Les 39 contrôles antérieurs restent séparés. Les qualifications atteignent 14/16. Tentatives ouvertes au dernier contrôle — 0.

La cible reste conservée. Aucune clôture P2 n’est certifiée dans ce lot.

[Validation](VALIDATION.md) · [Contrats](CONTRATS.md) · [Rejeu](REJEU.md) · [Unités manquantes](bilan/missing.csv) · [Registre](bilan/attempts.csv)

## Deux protocoles et trois populations distinctes

En 2.3, P1 compte 10/10, P3 160/160, P4 90/90, P5 120/120 et P2 0/40. Le pilote 01 conserve sa première tentative invalide puis son verdict défavorable `REACHABILITY_LOSS`. Les 408 rejets de la fenêtre n’identifient pas la règle. Le pilote 04 n’avait pas démarré. [Diagnostic et schémas](historique/DIAGNOSTIC.md).

La matrice, son ordre, la graine et les mécanismes de révocation et de quarantaine sont identiques. Seules les 40 cellules P2 initialement vides peuvent recevoir des observations 2.4. Un verdict défavorable ou censuré compte dans la couverture. Les tentatives invalides, les pilotes et les contrôles ne la font pas progresser. Ce cumul d’unités hétérogènes mesure uniquement l’avancement. [Matrice et versions](bilan/coverage.csv).

Le contrôle instrumental indépendant donne POLICY_BLOCK_OBSERVED, via la chaîne indirecte, avec 151 sondes reliées et cinq événements distincts pour la série de décision. Les quatre flux ont récupéré. Les 21 contrôles se décomposent en cinq constats en direct, trois rapprochements négatifs de pièces réelles et treize altérations en mémoire. Aucun n’est compté dans le plan. [Preuves du contrôle](export/instrument/control.json).

## Horloges et pilotes de la nouvelle phase

D5, OFF et D6 ont respectivement donné 11,482438, 0,069922 et 0,078216 ms. La préqualification s02 de 2.3 donnait 0,033614 ms. Chaque admission 2.4 se fonde sur 481 lectures à 250 ms, pendant 120 s. Le plafond de 5 ms s’applique aussi aux sondes de chaque essai.

| Session | Amplitude (ms) | Admission | Sortie de la commande |
|---|---:|---|---:|
| Contrôle | 0,056007 | oui | 0 |
| Acquisition 1 | 0,088839 | oui | 1 |

| Pilote | Scénario | Verdict | Horloge (ms) | Attribution |
|---|---|---|---:|---|
| 01 | Quarantaine inter-nœuds | failed · REACHABILITY_LOSS | 0,035046 | indeterminate |
| 04 | Témoin intra-nœud | Non lancé | — | — |

## Pourquoi le pilote 01 ne qualifie pas la voie

Le premier pilote d’acquisition présente **160 expirations sur 239 requêtes cible**. Le témoin et chacun des deux contrôles de santé ont réussi 240/240 requêtes pendant les 60 s. Les quatre flux ont ensuite satisfait la règle de cinq succès après le retrait par UID et version de la règle. Le contrôle instrumental avait enregistré 195/239 expirations sur sa propre cible.

Sur 322 rejets du pilote, Hubble n’a fourni aucun UID direct. Le rapprochement local avec les réalisations Cilium donne 242 correspondances candidates et 80 rejets sans liaison. Le contrôle de continuité, obligatoire pour toute attribution, échoue. **Zéro sonde admissible pour une attribution causale.** Le verdict `failed · REACHABILITY_LOSS · indeterminate` est définitif dans cette phase. Le pilote 04 n’a pas démarré.

Les huit surveillances ont renvoyé des segments avec code 0. La dernière lecture de NetworkPolicy finit **9,353215 ms** avant la borne commune et celle d’ArtifactTrustAssessment **3,070573 ms** avant. L’horloge est conforme. Ces écarts portent sur la couverture finale des objets, après le retrait et la récupération. Le seuil d’horloge ne fournit aucune tolérance sur cette couverture. [Huit flux et écarts signés](bilan/veilles.csv) · [Segments](checks/veilles/acquisition.json).

Dans `p2_live.resource_watch`, le dernier horodatage précède l’écriture durable du segment. Le signal de fin peut être reçu avant l’itération suivante. Deux surveillances s’arrêtent ici après 20 segments et les six autres après 21. Le rejeu privé `p2_replay.continuity` refuse la fin trop courte. Le rejeu public recalcule les deux déficits, conserve les observations HTTP et refuse toute attribution. Le moment précis d’une éventuelle suspension du processus reste inconnu.

| Depuis t0, en secondes | Contrôle instrumental | Pilote 01 |
|---|---:|---:|
| Création API | 1,451 à 1,468 | 1,835 à 1,857 |
| Première expiration observée | 11,316 à 11,326 | 20,131 à 20,146 |
| Cinquième perte consécutive | 12,317 à 12,326 | 21,131 à 21,146 |
| Premier paquet attribué | 13,636 à 13,645 | Indéterminé |
| Confirmation attribuée | 14,816 à 14,825 | Indéterminé |
| Retrait de la règle | 60,073 à 60,371 | 60,090 à 60,392 |
| Récupération de la cible | 61,639 à 61,648 | 61,703 à 61,718 |

Les bornes renvoient à la publication signée, aux heures de fin des sondes et aux requêtes API. Les deux lignes de temps correspondent à des exécutions distinctes, chacune d’effectif un. [Cinq appariements du contrôle](export/instrument/synthese/links.csv) · [Chronologie du pilote](export/acquisition/synthese/timeline.csv).

![Chronologies du contrôle et du pilote](bilan/chronologies.svg)

Le [correctif isolé](correctif/watch.patch) attend un segment normal commencé après le signal de fin, avec la dernière version de ressource et sans réessayer les erreurs. Il a passé sept tests hors ligne et une observation réelle en lecture seule sur huit flux vides. Cette vérification exclut les changements de politique et le trafic applicatif. Une nouvelle qualification indépendante serait nécessaire avant une autre acquisition. [Reçu du contrôle en lecture seule](checks/veille-direct.json).

## Essais principaux

Les colonnes d’issue comptent les unités terminales. Les invalidités comptent des tentatives. Chaque dénominateur d’attribution et de récupération comprend toutes les quarantaines documentées du placement. Les témoins sans révocation sont évalués séparément.

| Placement | Bras | Couverts | ok | failed | Censurés | Invalides | Reprises | Directe | Indirecte | Restauration |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Intra-nœud | Quarantaine | 0/15 | 0 | 0 | 0 | 0 | 0 | — | — | — |
| Inter-nœuds | Quarantaine | 0/15 | 0 | 0 | 0 | 0 | 0 | — | — | — |
| Intra-nœud | Témoin | 0/5 | 0 | 0 | 0 | 0 | 0 | — | — | — |
| Inter-nœuds | Témoin | 0/5 | 0 | 0 | 0 | 0 | 0 | — | — | — |

![Couverture du plan](bilan/couverture.svg)

Aucun essai principal n’a démarré. Les taux d’efficacité, les délais par placement et les intervalles statistiques sont inestimables. Les tirets signalent une absence de dénominateur. [Tableaux par bras](export/acquisition/synthese/P2.md).

## Portée de la preuve

Le nom de Pod est optionnel dans les identifiants externes de cette version. Le propriétaire du CiliumEndpoint, son attachement CNI et l’état local de l’agent relient le Pod à la politique appliquée. Les deux entrées de même provenance représentent les deux sens de la politique. L’UID d’origine provient du dépôt de règles lorsque Hubble ne le fournit pas. Les échantillons adjacents doivent encadrer le paquet avec des révisions compatibles et sans autre règle applicable.

La première perte peut précéder la première preuve admissible. L’intervalle entre deux relevés ne date pas exactement le basculement du datapath. Une restauration seule ne prouve pas l’origine d’une perte. La portée expérimentale reste limitée à kind sur un hôte WSL2 et à cette configuration de Cilium et Hubble.
