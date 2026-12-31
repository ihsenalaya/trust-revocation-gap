# Nœud B · délai de l’écho, C17 moins C15

Les 480 créneaux par flux suivent la réouverture signée de chaque condition pendant 120 s. Les colonnes d’échec couvrent chaque fenêtre entière. Le calcul du délai retient les numéros communs, à distance des frontières, avec une réponse réussie dans les deux essais et, sur la cible instrumentée, une opération éligible exécutée sans transition ambiguë. La référence ne mesure aucune opération applicative.

| Flux | Échecs C15 | Échecs C17 | Retenus / communs | Médiane des écarts (ms) | p95 des écarts (ms) |
|---|---:|---:|---:|---:|---:|
| client_target_new | 2/480 | 0/480 | 478/480 | +1,343265 à +1,345134 | +2,508548 à +2,510651 |
| client_target_persistent | 4/480 | 4/480 | 475/480 | +1,239903 à +1,242116 | +2,467078 à +2,469963 |
| target_client_new | 2/480 | 0/480 | 478/480 | +1,666454 à +1,674771 | +2,639367 à +2,644119 |
| target_client_persistent | 2/480 | 0/480 | 478/480 | +1,909787 à +1,911955 | +3,125522 à +3,127285 |
| client_witness_new | 0/480 | 0/480 | 480/480 | +0,132812 à +0,137384 | +1,364996 à +1,366668 |
| client_witness_persistent | 0/480 | 0/480 | 480/480 | +0,030905 à +0,032493 | +1,074106 à +1,079925 |
| witness_client_new | 0/480 | 0/480 | 480/480 | +0,071152 à +0,073461 | +1,241850 à +1,244944 |
| witness_client_persistent | 0/480 | 0/480 | 480/480 | +0,035401 à +0,037228 | +1,127026 à +1,128076 |
| target | 10/1920 | 4/1920 | 1909/1920 | +1,543461 à +1,547559 | +2,696850 à +2,697862 |
| witness | 0/1920 | 0/1920 | 1920/1920 | +0,069009 à +0,072010 | +1,195543 à +1,199878 |

En appariant par ordre depuis la réouverture, 1909 opérations cible sur 1920 entrent dans le contraste. Médiane +1,543461 à +1,547559 ms et p95 +2,696850 à +2,697862 ms.

Les bornes proviennent des lectures monotones qui encadrent le début de la tentative et la lecture de l’écho. Elles mesurent l’incertitude d’horodatage. Le p95 utilise le rang entier supérieur. Un seul essai par condition ne permet pas de séparer la variation de charge, les échanges TCP, la publication locale du reçu signé et le coût de la validation. Le contraste reste descriptif.

## Messages différés stricts

Une écriture doit être intégralement comprise entre les deux activations et être reçue après la réouverture. Le seuil de 180 ms est strict. La réception serveur, la validation applicative et la réponse dans le délai client sont trois événements différents.

- C15 · 0 sur 96 ont été lus avant 180 ms, dont 0 avec un écho à temps. 0 âge(s) à la frontière. Exécution non instrumentée.
- C17 · 0 sur 96 ont été lus avant 180 ms, dont 0 avec un écho à temps. 0 âge(s) à la frontière. Aucun cas de moins de 180 ms au contrôle. Ce sous-groupe ne permet aucune conclusion sur le filtre de génération.
