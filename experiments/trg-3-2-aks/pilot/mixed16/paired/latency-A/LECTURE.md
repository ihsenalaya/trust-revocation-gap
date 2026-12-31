# Nœud A · délai de l’écho, C16 moins C14

Les 480 créneaux par flux suivent la réouverture signée de chaque condition pendant 120 s. Les colonnes d’échec couvrent chaque fenêtre entière. Le calcul du délai retient les numéros communs, à distance des frontières, avec une réponse réussie dans les deux essais et, sur la cible instrumentée, une opération éligible exécutée sans transition ambiguë. La référence ne mesure aucune opération applicative.

| Flux | Échecs C14 | Échecs C16 | Retenus / communs | Médiane des écarts (ms) | p95 des écarts (ms) |
|---|---:|---:|---:|---:|---:|
| client_target_new | 0/480 | 0/480 | 476/476 | +1,376070 à +1,379034 | +2,605234 à +2,608159 |
| client_target_persistent | 0/480 | 4/480 | 476/476 | +1,380805 à +1,382543 | +2,643098 à +2,644019 |
| target_client_new | 0/480 | 0/480 | 476/476 | +1,713639 à +1,716970 | +3,081176 à +3,085822 |
| target_client_persistent | 0/480 | 0/480 | 476/476 | +2,023408 à +2,026833 | +3,224194 à +3,227108 |
| client_witness_new | 0/480 | 0/480 | 476/476 | +0,157141 à +0,158642 | +1,664841 à +1,667455 |
| client_witness_persistent | 0/480 | 0/480 | 476/476 | +0,056120 à +0,059493 | +1,555775 à +1,557247 |
| witness_client_new | 0/480 | 0/480 | 476/476 | +0,117965 à +0,121355 | +1,300158 à +1,303954 |
| witness_client_persistent | 0/480 | 0/480 | 476/476 | -0,011742 à -0,007600 | +1,307750 à +1,309233 |
| target | 0/1920 | 4/1920 | 1904/1904 | +1,639779 à +1,644539 | +3,010205 à +3,021163 |
| witness | 0/1920 | 0/1920 | 1904/1904 | +0,089037 à +0,092486 | +1,401410 à +1,404281 |

En appariant par ordre depuis la réouverture, 1916 opérations cible sur 1920 entrent dans le contraste. Médiane +1,636886 à +1,639811 ms et p95 +2,924796 à +2,928340 ms.

Les bornes proviennent des lectures monotones qui encadrent le début de la tentative et la lecture de l’écho. Elles mesurent l’incertitude d’horodatage. Le p95 utilise le rang entier supérieur. Un seul essai par condition ne permet pas de séparer la variation de charge, les échanges TCP, la publication locale du reçu signé et le coût de la validation. Le contraste reste descriptif.

## Messages différés stricts

Une écriture doit être intégralement comprise entre les deux activations et être reçue après la réouverture. Le seuil de 180 ms est strict. La réception serveur, la validation applicative et la réponse dans le délai client sont trois événements différents.

- C14 · 2 sur 104 ont été lus avant 180 ms, dont 2 avec un écho à temps. 0 âge(s) à la frontière. Exécution non instrumentée.
- C16 · 0 sur 96 ont été lus avant 180 ms, dont 0 avec un écho à temps. 0 âge(s) à la frontière. Aucun cas de moins de 180 ms au contrôle. Ce sous-groupe ne permet aucune conclusion sur le filtre de génération.
