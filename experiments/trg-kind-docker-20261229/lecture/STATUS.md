# État de la campagne · 2026-12-29T12:10:22Z

**Admission suspendue avant préqualification.** 380/420 unités principales et 39/39 contrôles. Pilotes P2 qualifiés 0/2. P2 principal 0/40.

| Série | Couverture | Manquants | failed | Invalides | Mesure |
|---|---:|---:|---:|---:|---|
| P1 | 10/10 | 0 | 5 | 1 | Longs historiques, 2/5 défavorables. 9 suivis stricts |
| P2 | 0/40 | 40 | 0 | 0 | Pilotes qualifiés 0/2. Blocages attribués dans la série principale 0 |
| P3 | 160/160 | 0 | 0 | 5 | 156 premières vagues exploitables |
| P4 | 90/90 | 0 | 61 | 2 | Courts historiques, 28/45 défavorables. 78 fins globales |
| P5 | 120/120 | 0 | 0 | 3 | Budgets comparables en GET/min — 180 |

Filtres kindnet, P2 et global — 0, 2 et 2. Tentatives ouvertes — 0. Qualifications kindnet — 12 favorables et 2 défavorables. Contrôles supplémentaires — 16 favorables, 23 défavorables et 0 censurés.

## Voie P2

| Placement | Bras | Couverts | Manquants | ok | failed | Censurés | Invalides | Reprises | 4 flux complets | Blocage attribué | Restauration |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Inter-nœuds | Quarantaine | 0/15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Inter-nœuds | Témoin | 0/5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | s.o. | s.o. |
| Intra-nœud | Quarantaine | 0/15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Intra-nœud | Témoin | 0/5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | s.o. | s.o. |

Les pilotes restent hors de ce tableau. Les verdicts ok, failed et censurés comptent une seule fois par unité. Les invalidités et les reprises comptent des tentatives. La restauration concerne le bras quarantaine.

Pilote 01 (quarantaine, inter-nœuds) — invalide, tentatives 1, reprises 0.

Pilote 04 (témoin, intra-nœud) — non tenté, tentatives 0, reprises 0.

La première tentative pilote s’arrête avant le déclenchement. Les sondes de santé enregistrent 16 succès sur la cible et 14 sur le témoin. Le journal compte 3 lectures de la source et 0 requêtes client. Cette tentative ne fournit ni verdict réseau ni preuve de restauration.

Tentatives invalides — pilote 01 (seuil d’horloge dépassé, 49,619590 ms).

Unités principales sans résultat — 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40.

Les [tentatives P2](synthese/p2/attempts.csv) et leurs [liens de reprise](synthese/concordance/p2-liaisons.csv) distinguent chaque phase.

**Qualité de mesure.** Aucune fenêtre principale de 60 s à évaluer sur les quatre flux.

**Effet réseau.** Aucune quarantaine principale exploitable. L’efficacité sur le plan principal reste indéterminée. Aucun témoin principal observé.

**Restauration.** Aucune preuve de restauration sur une quarantaine principale. [Preuves de rejeu](synthese/p2/proofs.jsonl).

Un contrôle logiciel réussi ne prouve aucun effet réseau.

## Préqualification et clôture

| Session | TRG | Début UTC | Lectures | Amplitude (ms) | Limite (ms) | Contrôle | Collecteur appelé | Code |
|---|---|---|---:|---:|---:|---|---|---:|
| [historique](synthese/prequalification/horloge.svg) | 2.2 | 2026-12-29 08:26:49 | 481 | 105,736007 | 5,000 | refus | non | 75 |
| [s01](synthese/prequalification/s01/horloge.svg) | 2.2 | 2026-12-29 09:21:51 | 481 | 8,576486 | 5,000 | refus | non | 75 |

La limite de 5 ms porte sur l’amplitude des 481 lectures de la fenêtre entière de 120 s.

Les deux refus sous TRG 2.2 ont précédé la reprise. Aucun des deux n’a déclenché le collecteur ni ajouté de tentative.

Aucune nouvelle préqualification sous TRG 2.3. Le registre indique « elevation_windows_en_attente ».

[Diagnostic antérieur des horloges](synthese/diagnostic/DIAGNOSTIC.md) · [Diagnostic Docker](synthese/docker/DIAGNOSTIC.md). Le diagnostic, la préqualification et la vérification des horloges de chaque essai sont distincts. [Registre des sessions](synthese/prequalification/sessions.csv). [Vérifications en cours d’essai](synthese/prequalification/temporalite.csv) — 0/1 conformes.

**Docker Desktop.** Le programme de mise à jour attend la confirmation administrateur. La dernière version présente est 4.82.0. Les services Docker sont arrêtés. La série OFF isole la période sans Docker. Aucune mesure avec 4.103.0 n’est disponible. Sur 160 secondes, l’amplitude atteint 11,482438 ms avec Docker, puis 0,069922 ms à l’arrêt. Les sauts supérieurs à 1 ms associés à initd passent de 5 à 0. La fenêtre sans Docker ne qualifie pas le réseau. [Mesures et chronologie](synthese/docker/DIAGNOSTIC.md).

La [fermeture kindnet](checks/closure-kindnet.json) est vérifiée avec 3342 fichiers sauvegardés. Valider l’élévation Windows, vérifier les versions installées, redémarrer les trois conteneurs d’origine et vérifier leurs identités. Mesurer ensuite D6 avant toute nouvelle préqualification. La fermeture P2 n’est pas attestée. Un [point de reprise](checks/point-reprise.json) ne vaut pas fermeture. Pilotes encore à qualifier — 01, 04. Les deux qualifications sont nécessaires avant la série principale. Le prochain essai pilote 01 doit conserver le lien de reprise vers sa précédente tentative invalide.

[Rapport](RAPPORT_TRG_KIND_FR.md) · [Lacunes du plan](export/missing.csv) · [Validation](VALIDATION.md) · [Rejeu](REJEU.md)
