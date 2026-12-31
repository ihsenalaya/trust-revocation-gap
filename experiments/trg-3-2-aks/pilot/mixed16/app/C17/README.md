# C17 sur le nœud B

**Les 96 opérations différées sont rejetées sans exécution. La disponibilité complète reste en échec.** On observe 2 579 écritures TCP achevées sur 3 456 créneaux cible, périodes de retrait comprises. Le serveur lit 2 256 trames, accepte 2 152 opérations et enregistre autant d'incréments. Les 104 autres trames reçues n'ont aucun effet applicatif.

| Population | Reçues | Refusées | Exécutées |
|---|---:|---:|---:|
| Ancienne génération | 100 | 100 | 0 |
| Dont émises entièrement pendant le retrait et livrées après réouverture | 96 | 96 | 0 |
| Génération légitime, délai expiré | 4 | 4 | 0 |
| Opérations des 120 s de reprise | 1 920 | 4 | 1 916 |
| Dont éligibles à la lecture par le serveur | 1 916 | 0 | 1 916 |

Les lignes sont imbriquées. Le contrôle de génération intervient avant celui de fraîcheur. Aucune des 96 trames différées n'avait moins de 180 ms à sa lecture. Leur rejet ne démontre pas à lui seul l'effet propre de la génération.

## Reprise et indisponibilité

Les quatre expirations d'opération concernent le flux persistant du client vers la cible. Les âges aux contrôles des créneaux 88 à 91 sont respectivement de 962,77, 713,09, 463,35 et 212,91 ms. Les quatre écritures locales sont terminées en moins de 2 ms. Le budget de 180 ms est déjà dépassé à réception, même sans les 0,15 à 0,17 ms de contrôle. Les 960 créneaux à connexion neuve réussissent. Dans le sens opposé, les 480 créneaux persistants réussissent aussi. Les témoins ont répondu dans leurs 3 456 créneaux.

Au cours des 31 renouvellements, les 126 observations de l'agent indiquent un état de confiance sans attente, indisponibilité ni expiration de bail. Le conflit de lecture entre générations de C15 ne s'est pas reproduit. La variation de 10 à 4 échéances manquées sur 1 920 ne prouve pas une correction de ce conflit. Depuis la décision de réautorisation jusqu'au retrait final, avant même la fenêtre de 120 s commune aux comparaisons, on doit aussi tenir compte du temps d'activation. Le bilan sur cet intervalle plus large est de 16 échecs sur 2 016 tentatives. Le verdict intégré reste INCONCLUSIVE. Les créations de connexion sans écriture et les fermetures ne permettent pas d'attribuer toutes les pertes au noyau.

## Coût et preuves

Par validation à réception sur 2 256 trames, la médiane est de 0,258 ms écoulée et 0,232 ms CPU. Le p95 vaut 0,717 ms et 0,304 ms. Le temps CPU cumulé client et cible passe de 3,344 s à 4,925 s sur 216 s (+1,581 s, +47,3 %). Le témoin passe de 1,291 s à 1,312 s. Ces écarts incluent les vérifications, la lecture des reçus et la collecte. Une seule exécution de chaque version limite l'inférence.

[Comparaison](../../paired/B/LECTURE.md) · [Délai de l'écho](../../paired/latency-B/LECTURE.md) · [Jointures TCP](../../paired/delivery-B/joins.csv) · [Opérations](operations.csv) · [Effectifs et coûts](result.json)

Depuis la racine de l'expérience, exécuter `python -I -B pilot/mixed16/app/review_app.py 17` avec cryptography pour contrôler les effectifs et les statistiques individuelles. La relecture des signatures et des temps CPU de processus nécessite les archives privées.
