## RQ4 — Coût des consultations et délai de révocation

**Seul le budget de 180 GET/min satisfait le critère nominal strict.** L'égalité opérationnelle des coûts reste non établie pour la comparaison globale. Chaque budget exige 30 paires, la concordance du compteur et des GET pour chaque bras et un écart agrégé ≤ 2 % de la moyenne des deux débits. Le plan compare les stratégies natives avec leurs réglages. À 120 puis 180 GET/min, τ vaut 6 puis 4 s pour PeriodicUniform (U) et 9 puis 6 s pour Adaptive (A). Aucun limiteur global partagé.

Le cumul descriptif associe 28 paires historiques et 32 nouvelles paires du même plan, soit 1440 événements. Hors cumul, on compte 6 bras de qualification, 2/2 paires diagnostiques et 0 bras principaux sans appariement valide. Journal principal de continuation — 67 départs, 64 bras rejoués, 3 tentatives invalides, 0 en attente de clôture ou de validation.

| Budget | Fenêtre | Paires | GET U / A | GET/min U / A | Écart agrégé | Bras concordants |
|---:|---|---:|---:|---:|---:|---:|
| 120 | 72 s | 30/30 | 4318 / 4320 | 119,9444 / 120,0000 | 0,0463 % | 59/60 |
| 120 | Entre relevés | 30/30 | 4319 / 4320 | 119,9680 / 119,9961 | 0,0234 % | 60/60 |
| 180 | 72 s | 30/30 | 6470 / 6458 | 179,7222 / 179,3889 | 0,1856 % | 60/60 |
| 180 | Entre relevés | 30/30 | 6470 / 6458 | 179,7159 / 179,3830 | 0,1854 % | 60/60 |

Les deux fenêtres commencent à la fin du relevé initial. La seconde finit au début du relevé final. Sur 120-24 U, 143 incréments pour 142 GET nominaux et 143 entre relevés. Le GET tardif ne corrige pas le critère gelé. Sur 180-20, l'écart individuel de 2,421 % est diagnostique.

Les délais API utilisent les bornes monotones du POST et des lectures d'état, plafonnées à 30 s. Δ mesure la différence moyenne A − U sur les quatre cibles de la classe puis sur les paires. Un Δ négatif favorise A. Les IC à 95 % sont des enveloppes descriptives de 5 000 rééchantillonnages de paires entières, sans correction multiple. Le second IC maintient les effectifs de chaque campagne. À 5 s, le tableau donne les succès certains et les cas indéterminés entre parenthèses.

| Budget | Classe | n par bras | ≤ 5 s U / A | Part des GET U / A (%) | Δ (s) | IC (s) | IC stratifié (s) |
|---:|---|---:|---:|---:|---:|---:|---:|
| 120 | High | 120 | 96 (3) / 120 (0) | 33,3 / 44,4 | [-0,916 à -0,386] | [-1,286 à -0,031] | [-1,281 à -0,032] |
| 120 | Medium | 120 | 105 (7) / 107 (3) | 33,3 / 33,3 | [-0,219 à 0,314] | [-0,278 à 0,373] | [-0,274 à 0,369] |
| 120 | Low | 120 | 90 (8) / 70 (2) | 33,3 / 22,2 | [0,850 à 1,381] | [0,357 à 1,856] | [0,411 à 1,838] |
| 180 | High | 120 | 120 (0) / 120 (0) | 33,3 / 44,4 | [-0,936 à -0,405] | [-1,133 à -0,206] | [-1,128 à -0,213] |
| 180 | Medium | 120 | 120 (0) / 120 (0) | 33,3 / 33,4 | [-0,246 à 0,285] | [-0,397 à 0,459] | [-0,391 à 0,453] |
| 180 | Low | 120 | 120 (0) / 100 (6) | 33,3 / 22,2 | [0,505 à 1,035] | [0,168 à 1,363] | [0,166 à 1,370] |

Les bornes moyennes indiquent des délais plus courts avec A en High et plus longs en Low aux deux budgets. Zéro appartient à 2/6 IC ordinaires et 2/6 IC stratifiés. Détections certaines — 1440/1440 à 10 s, 1440/1440 à 20 s, 1440/1440 à 30 s. Événements censurés — 0. Le retrait symétrique des cibles touchées par les sept disjonctions historiques PUT UTC / API monotone modifie les bornes de Δ d'environ 0,069 s au maximum. Les horloges restent distinctes. L’analyse complémentaire [RQ4 sur les PUT](../p5-put/RQ4-put.md) rapproche les journaux liés et distingue UTC et temps monotone.

Intervalles au-delà de τ — U 11508/11508, A High et Medium 0/8862, A Low 2636/2636. Sur 23006 intervalles, 0 dépassent 20 s et 0 restent ouverts à droite. Ces observations brèves ne garantissent pas l'absence de famine. Erreurs source nominales — 0. Reprises et caches sans mesure commune fiable.

Les CSV `rq4-costs`, `rq4-classes` et `rq4-effects` séparent historique, continuation, cumul et diagnostics. Les CSV `rq4-pairs` et `rq4-contrasts` détaillent le plan et les contrastes par paire.
