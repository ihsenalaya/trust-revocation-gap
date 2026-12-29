# TRG P2 · État au 29 décembre 2026

**Acquisition arrêtée au pilote 01.** Le contrôle technique hors matrice a donné cinq rejets consécutifs attribués indirectement. Le pilote de qualification suivant a perdu la joignabilité, avec restauration observée et attribution indéterminée. La règle de continuité a empêché le démarrage du 04.

| Périmètre | Documenté | Reste |
|---|---:|---:|
| Unités principales TRG | 380/420 | 40 |
| P2 inter-nœuds, quarantaines et témoins | 0/15 et 0/5 | 20 |
| P2 intra-nœud, quarantaines et témoins | 0/15 et 0/5 | 20 |
| Pilotes P2 qualifiés en acquisition | 0/2 | 2 |
| Contrôles supplémentaires antérieurs | 39/39 | 0 |
| Qualifications cumulées | 14/16 | 2 |

P1, P3, P4 et P5 restent respectivement à 10, 160, 90 et 120 observations. Aucun essai principal P2 n’a produit de résultat favorable, défavorable, censuré ou invalide. L’efficacité sur le plan est indéterminée. Aucune tentative ouverte. La cible a été conservée.

**Cause de l’arrêt.** Les surveillances de NetworkPolicy et d’ArtifactTrustAssessment se terminent 9,353215 ms et 3,070573 ms avant la borne requise. L’horloge reste dans la limite. Le pilote inter-nœuds 01 de 2.4 reste `failed`. Le refus du 04 a entraîné le code 1 du lanceur. Le code de couverture est 2.

Le [correctif proposé](correctif/watch.patch) a été testé en dehors de la campagne. Toute nouvelle tentative de qualification nécessite une nouvelle phase autorisée, un contrôle sur des objets actifs, un gel distinct, une préqualification complète puis de nouveaux pilotes 01 et 04. Les identifiants clos de 2.3 et 2.4 ne sont pas réutilisables.

[Rapport](RAPPORT_TRG_KIND_FR.md) · [Liste des 40 unités manquantes](bilan/missing.csv) · [Tentative](bilan/attempts.csv) · [Résultats du contrôle](export/instrument/synthese/P2.md) · [Validation](VALIDATION.md) · [Rejeu](REJEU.md)
