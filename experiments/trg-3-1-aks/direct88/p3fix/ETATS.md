# Quarantaine, états de décision et fin des Pods

Le [second calcul](channels.py) recoupe les [deux archives vérifiées](channels.json) avec le dernier relevé du canal de décision par cible. Chaque cible est reliée à un seul POST d’éviction. Le dénominateur de ce contrôle est la cible de la vague, et non une répétition indépendante.

| Cibles | Réconciliations | Baux valides au départ | Absences API confirmées à 60 s | Canaux REVOKED/applied | Canaux REVOKED/failed | 409 sur éviction |
|---:|---:|---:|---:|---:|---:|---:|
| [40](p3-01-40-1.json) | 1 | 40/40 | 40/40 | 40/40 | 0/40 | 14/40 |
| [80](p3-01-80-2.json) | 2 | 80/80 | 80/80 | 76/80 | 4/80 | 12/80 |

Les quatre erreurs d’action résiduelles à 80 correspondent à des évictions en conflit HTTP 409. Huit autres 409 de la même vague correspondent ensuite à un canal appliqué. Un code 409 ne suffit donc pas à prévoir le dernier état. Sur les 80 cibles, 58 réponses 404 à l’éviction et 10 réponses 201 sont associées à des canaux appliqués. La suppression par le contrôleur du Deployment après réduction à zéro peut faire disparaître la cible avant l’éviction. Le statut API ne donne ni l’arrêt du dernier PID ni la preuve d’une coupure réseau. On ne connaît pas la durée de persistance du statut failed après le dernier échantillon.

Les deux vagues sont des contrôles complémentaires exclus des 88. Le délai de convergence se réfère au statut de révocation, à la demande effective de zéro réplique et aux absences API confirmées. La cohérence opérationnelle du canal doit être lue à part. Les 24 répliques expérimentales P5 avaient été mises au repos pour la vague à 80. La charge de fond des deux vagues diffère.
