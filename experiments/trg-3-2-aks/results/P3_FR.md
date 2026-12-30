# P3 · Quatre vagues de 80 cibles sur AKS

Comparaison appariée aux [archives 3.1](comparateurs-p3.json), hors campagne principale. Les quatre vagues ont 80 autorisations valides à la barrière, 80 confirmations API en 60 secondes et un suivi API stable. Le [critère conjoint](../p3/DELAIS.md) est démontré pour deux vagues sur quatre.

| Vague | API en s | Canaux prouvés avant 60 s | Fin 3.1 → 3.2 | HTTP 201 suivis de 404 | HTTP 409 résolus | Écart API en s | Écart CPU en s | Écart appels |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [01-80-4](p3-r13.json) | 50,802 | 80/80 | 78 → 80 | 0 | 0 | +1,280 | −0,10 | −62 |
| [01-80-1](p3-r15.json) | 59,285 | 78/80 | 75 → 80 | 33 | 45 | +9,809 | +0,02 | +39 |
| [02-80-1](p3-r17.json) | 57,782 | 78/80 | 72 → 79 | 38 | 41 | +8,698 | −0,07 | −19 |
| [02-80-2](p3-r20.json) | 52,783 | 80/80 | 72 → 80 | 5 | 13 | +3,496 | +0,15 | +18 |

## Portée de la correction

Les deux copies privées ont été relues. La [table complète](p3.csv) donne les empreintes des acquisitions, les temps de lecture, les écarts de file, de mémoire résidente et de requêtes de transport. Les deux relevés opérationnels finissent respectivement entre 58,542 et 58,568 s et entre 64,865 et 64,895 s. Le calcul ajoute 5 ms de marge. Seule la lecture finale existait en 3.1. On peut comparer les états finaux, pas calculer une amélioration à 60 s depuis ces références.

- Sur 320 cibles, 316 canaux sont prouvés avant 60 s et inchangés à la lecture finale. On compte 319 canaux appliqués à la fin, contre 297 précédemment. Pour les trois arrivées supplémentaires entre les relevés, le côté de la borne de 60 s reste inconnu.
- Les 99 évictions initialement en conflit ont une résolution vérifiée et aboutissent à un canal appliqué. Pour les 76 réponses 201, les 76 relectures démontrent une absence par nom. Seuls 75 des 76 canaux correspondants sont appliqués à la fin. Les autres cibles peuvent disparaître dès la réduction des réplicas, sans POST.
- Sur 02-80-1, le dernier canal manquant est REVOKED/failed. Le rejeu du transport et du journal de traitement retrouve pour cette cible un POST 201 vers +48,175 s, un GET 404 vers +48,273 s, les relectures des ReplicaSets et Pods puis les écritures du canal et du statut acceptées. L'opération se termine avec le résultat rejected et un délai de reprise prévu de 250 ms. Aucune nouvelle exécution pour cette cible n'est visible ensuite dans le suivi. L'observation ne permet pas de désigner l'état précis qui a fait refuser le contrôle final. Un code HTTP 200 sur l'écriture d'un état failed ne signifie pas que l'action est appliquée.
- La confirmation API est plus lente sur les quatre vagues. L'écart médian apparié est de +6,097 s. L'attente médiane en file augmente dans les quatre cas. Le CPU contrôleur cumulé est inchangé à la précision publiée (8,97 s contre 8,97 s), les appels diminuent de 24 au total. Ces compteurs ne couvrent pas tout le coût du cluster.

Une observation par version et condition, sélection sur incident et absence de permutation des versions limitent l'interprétation. Les 320 cibles ne sont pas 320 répétitions indépendantes. Cette correction réduit l'écart opérationnel observé sans démontrer sa disparition ni un gain de vitesse. Conserver les deux vagues à concurrence 1 telles quelles. Pour un prochain instrument distinct, horodater chaque publication opérationnelle avec accusé et tracer la raison de la dernière vérification de propriété ainsi que le début effectif de la reprise.
