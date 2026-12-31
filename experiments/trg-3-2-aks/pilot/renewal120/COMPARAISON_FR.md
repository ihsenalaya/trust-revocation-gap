# Renouvellement légitime, référence avant correction

Deux acquisitions séquentielles, une par nœud, hors des 88. Le changement de nœud s'accompagne d'une identité, d'une cible et d'un journal distincts. A et B désignent ici des nœuds. Les deux utilisent le mécanisme C sous Renewal2.

| Mesure | [A, C10](published/A/overview.csv) | [B, C09](published/B/overview.csv) |
|---|---:|---:|
| Durée, secondes | 192 | 192 |
| Décision depuis le premier créneau, secondes | 124,182 | 122,957 |
| Décisions de confiance engagées sous trafic avant retrait | 31 | 31 |
| Opérations hors délai avant décision | 52/1 988 | 54/1 968 |
| Interruptions résolues par flux | 44/44 | 40/40 |
| Générations Pending avant retrait | 7 | 6 |
| Lectures indisponibles avant retrait | 4 | 4 |
| Échantillons expirés avant retrait | 0/136 | 0/132 |
| Décision → activation, ms | 913,905 à 913,922 | 940,354 à 940,365 |
| Début du refus stable commun depuis décision, ms | 1 068,44 | 1 043,83 |
| Succès initiés après activation sur la cible | 0/1 068 | 0/1 088 |
| Témoin sur toute la fenêtre | 3 072/3 072 | 3 072/3 072 |

**Disponibilité en échec sur les deux nœuds.** Les quatre flux de la cible sur [A](published/A/streams.csv) perdent chacun 13 échéances. Les décomptes par flux sont corrélés. Une écriture TCP réussie côté émetteur ne prouve pas une réception. Sur [B](published/B/streams.csv), [l’analyse des fermetures](causes/README.md) distingue deux dépassements postérieurs à une réouverture.

Les activations ont respecté une seconde. Le premier refus stable commun dépasse cette cible. Le verdict intégré reste indéterminé sur les deux nœuds. Des pertes précèdent l'activation, une autorisation antérieure a été échantillonnée après une nouvelle écriture et la trace CRI manque. La première décision précède les sondes de 119,31 s sur A et de 127,09 s sur B. La disponibilité initiale et une réautorisation continue ne sont pas démontrées. Les bornes d'activation sont des incertitudes de mesure, sans inférence statistique à partir des requêtes.
