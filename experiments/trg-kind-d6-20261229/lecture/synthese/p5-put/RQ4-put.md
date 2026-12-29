### RQ4 — Sensibilité à la mesure du PUT

**La mesure principale reste le délai de détection API.** Elle encadre le POST et la première observation de l'état révoqué sur l'horloge monotone. Le diagnostic PUT UTC part de l'instant d'émission signé, antérieur à la signature, et borne l'écriture entre le début du PUT de statut et la réception des en-têtes HTTP 200. Ces deux définitions diffèrent par leur origine et leur événement final. La reprise permet aussi de mesurer le PUT sur la même horloge monotone que le POST, en conservant ses deux bornes.

**Sept intervalles historiques restent disjoints sur 672.** Leur borne basse PUT UTC dépasse la borne haute API de 1,465 à 47,112 ms. La variation de l'écart UTC − monotone entre début du POST et fin du relevé API vaut +31,836 à 103,525 ms. On retrouve exactement le dépassement en retranchant de cette variation la marge UTC entre début du PUT et fin du relevé API, puis le délai UTC entre début du POST et émission. Cette identité ne détermine pas la cause du décalage. Les sept cas se recoupent avec l'API réexprimée en UTC depuis l'émission et, séparément, avec la projection monotone locale du PUT. Aucune borne principale n'est remplacée.

Dans la reprise, les 768 événements principaux et les 48 événements témoins ont chacun une décision REVOKED attribuée à un PUT 200 unique sans conflit. Aucune disjonction avec l'API, en UTC comme en monotone. La variation d'écart UTC − monotone mesurée cette fois entre début du POST et début du PUT vaut -34,413 à 29,803 ms sur les 768 événements. Les témoins restent hors cumul.

Le tableau donne les bornes de la différence moyenne Adaptive − PeriodicUniform et son enveloppe bootstrap à 95 %, en secondes. Les 5 000 tirages portent sur les 30 paires entières de chaque budget. Une borne négative indique un délai plus court pour Adaptive à cette extrémité de l'intervalle.

| Budget | Classe | Δ API | IC API | Δ PUT UTC | IC PUT UTC |
|---:|---|---:|---:|---:|---:|
| 120 | High | [-0,916 à -0,386] | [-1,286 à -0,031] | [-0,672 à -0,638] | [-1,040 à -0,286] |
| 120 | Medium | [-0,219 à 0,314] | [-0,278 à 0,373] | [0,034 à 0,067] | [-0,024 à 0,125] |
| 120 | Low | [0,850 à 1,381] | [0,357 à 1,856] | [1,101 à 1,132] | [0,606 à 1,612] |
| 180 | High | [-0,936 à -0,405] | [-1,133 à -0,206] | [-0,692 à -0,660] | [-0,890 à -0,463] |
| 180 | Medium | [-0,246 à 0,285] | [-0,397 à 0,459] | [0,014 à 0,046] | [-0,136 à 0,219] |
| 180 | Low | [0,505 à 1,035] | [0,168 à 1,363] | [0,765 à 0,796] | [0,423 à 1,128] |

Sur les 720 comparaisons de cibles appariées, les effectifs Uniform plus rapide / Adaptive plus rapide / indéterminé passent de 191 / 185 / 344 en API à 334 / 335 / 51 en PUT UTC. Le classement change pour 293/720 cibles (140/336 historiques et 153/384 nouvelles) et 68/180 contrastes par paire et classe. Le PUT monotone change 144/384 classements dans la reprise. Aucune préférence certaine ne s'inverse. À 5 s, le nombre d'événements indéterminés passe de 29 à 3 sur 1 440 en PUT UTC.

Les deux enveloppes de chaque budget favorisent Adaptive en High et Uniform en Low. Elles incluent zéro en Medium. Retirer symétriquement les sept cibles historiques et leurs homologues déplace les bornes de Δ d'environ 0,069 s au maximum en API et 0,073 s en PUT UTC. Ces analyses laissent inchangés le coût nominal et son verdict.
