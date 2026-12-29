# État de la campagne · 2026-12-29T08:31:33Z

**380/420 unités principales et 39/39 contrôles.** Le filtre kindnet est à 0. Le contrôle privé global, le filtre P2 et le filtre toutes voies rendent 2. Aucune tentative ouverte. Le pilote initial et la préqualification de ce jour sont deux événements distincts. La préqualification a empêché l’ouverture d’une session. Aucune unité historique n’a été relancée.

| Série | Avant correction | Après correction | Effet de la révision |
|---|---:|---:|---|
| P1 | 10/10 | 10/10 | Longs historiques, 0 affiché → 2/5 défavorables. 9/10 suivis stricts |
| P2 | 0/40 | 0/40 | Un pilote invalide confirmé. Nouvelle préqualification au code 75 |
| P3 | 160/160 | 160/160 | 156/160 premières vagues exploitables |
| P4 | 90/90 | 90/90 | Courts historiques, 0 affiché → 28/45 défavorables. 78/90 fins globales |
| P5 | 120/120 | 120/120 | Comparabilité établie à 180 GET/min uniquement |

Les 14 qualifications kindnet sont rejouées, dont 12 favorables et 2 défavorables. Les deux pilotes P2 restent à qualifier. Les contrôles hors plan se répartissent en 16 favorables et 23 défavorables.

## Ce qui reste

- Revoir le mécanisme de synchronisation périodique avant toute nouvelle qualification. La source commune, la synchronisation et la configuration système sont inchangées. Aucun redémarrage de WSL ni de la cible.
- Dès qu’une correction indépendante documentée rend plausible la limite de 5 ms, utiliser la [commande protégée](REJEU.md#reprise-privée-de-p2). Une fenêtre conforme doit être suivie de la reprise du pilote 01 lié à la tentative invalide, puis du pilote témoin 04. Les essais principaux exigent ces deux qualifications.
- Les [40 unités restantes](export/missing.csv) vont de p2-plan-01 à p2-plan-40 dans leur ordre indépendant de dix blocs. Sont prévus 15 essais de quarantaine et 5 témoins pour chaque placement intra et inter-nœuds. Les mêmes numéros en phase pilote ne remplissent aucune ligne principale.

Le cluster kindnet est fermé. Sa sauvegarde contient 3 342 fichiers vérifiés. La cible P2 existante reste disponible, avec ses accès privés. Le [point privé](checks/point-reprise.json) contient 3368 fichiers vérifiés. Ce reçu de sauvegarde ne vaut pas fermeture.

[Rapport](RAPPORT_TRG_KIND_FR.md) · [Validation](VALIDATION.md) · [Rejeu](REJEU.md)
