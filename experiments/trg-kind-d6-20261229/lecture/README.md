# TRG 2.3 sur kind · D6 et pilote P2 du 29 décembre 2026

**L’horloge a satisfait le seuil de 5 ms. Le pilote de quarantaine inter-nœuds a perdu la connexion à la cible, sans preuve suffisante pour attribuer les rejets à la règle TRG.** Le témoin et les deux sondes de santé répondent durant toute la fenêtre. La restauration des quatre flux est confirmée. Le verdict défavorable du pilote 01 interdit de lancer le pilote 04 et les 40 unités principales sous ce protocole.

| Objectif | Résultat |
|---|---|
| Pilotes P2 qualifiés | 0/2. Un seul pilote tenté, avec une tentative invalide puis une tentative valide défavorable |
| P2 principal | 0/40. Aucune estimation d’efficacité |
| Plan cumulé | 380/420, dont 66 résultats défavorables P1/P4 |
| Contrôles supplémentaires | 39/39 |
| Qualifications | 14/16 selon les règles par voie |
| Tentatives ouvertes | 0 |
| Clôture | kindnet vérifiée. P2 conservée avec sauvegarde partielle |

- [Chronologie du pilote 01](synthese/p2-attribution/diagnostic.md) et [relevés sonde par sonde](synthese/p2-attribution/sondes-cible.csv)
- [Comparaison D5, OFF et D6](synthese/docker/DIAGNOSTIC.md) et [sessions de préqualification](synthese/prequalification/sessions.csv)
- [État et effectifs détaillés](STATUS.md), [rapport](RAPPORT_TRG_KIND_FR.md), [validation](VALIDATION.md) et [rejeu hors ligne](REJEU.md)
- [Écarts avec la livraison précédente](diff/revision-2f23927.csv), [unité et tentative de reprise](synthese/concordance/p2-liaisons.csv), [journal](checks/journal.json) et [unités manquantes](export/missing.csv)

Le ZIP de contrôle contient les observations pseudonymisées et les programmes de recalcul. Les originaux et leurs accès demeurent privés. Le code de couverture 2 est attendu.
