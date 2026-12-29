### RQ2 et RQ3 · Quelle écriture borne l’état révoqué ?

**11 des 81 essais P1/P4 de reprise hors pilotes** permettent de resserrer l’état observé par un PUT. On en compte 4/45 dans P4 principal, 6/30 dans P4 ciblé, 0/5 dans P1 principal et 1/1 dans P1 ciblé. Les 70 autres conservent les bornes GET.

La table des transitions contient 147 lignes pour ces essais. Elle relie 114 réponses HTTP 200 à une réconciliation, dont 81 avec un PATCH et deux POST et 33 reprises sans action après 33 conflits HTTP 409. Dans cette table, 52 essais comportent un seul succès. Ce décompte ne détermine pas quelle écriture a produit la version vue par le premier GET révoqué.

P1/P4 compte 246 PUT réussis dont la requête commence entre la première lecture de la révocation par le contrôleur et la fin du premier GET observant cet état. Cinq essais n’ont qu’un candidat. Dans six autres, le lien à la version observée distingue un PUT parmi deux candidats. Les 11 couples de versions de ressource requête et réponse concordent chacun avec une seule ligne HTTP 200 du même essai. Les exports utilisent des pseudonymes différents pour l’UID et la réconciliation. Pour ces deux clés, le contrôle repose sur le rejeu existant.

Sur les 11 essais, la largeur médiane passe de 281,729 ms à 19,567 ms après annulation de la largeur commune de t₀. Seuls trois resserrements principaux et quatre ciblés concernent les profils du contraste `grace0 − sigterm`.

| Série et origine de l’état | Paires | API confirmée, médiane (s) | − / + / ? | p Holm | CRI confirmé, médiane (s) | p Holm |
|---|---:|---|---:|---:|---|---:|
| P4 principal · GET | 15 | [−0,617 à 0,008] | 7 / 0 / 8 | 1 | [1,700 à 2,366] | 0,0004883 |
| P4 principal · GET + PUT lié | 15 | [−0,553 à −0,012] | 8 / 0 / 7 | 1 | [1,812 à 2,366] | 0,0004883 |
| P4 ciblé · GET | 10 | [−0,794 à −0,222] | 8 / 0 / 2 | 0,2188 | [2,761 à 3,410] | 0,01562 |
| P4 ciblé · GET + PUT lié | 10 | [−0,772 à −0,269] | 9 / 0 / 1 | 0,08594 | [2,884 à 3,402] | 0,01562 |
| Cumul principal · GET | 30 | [−0,744 à −0,139] | 19 / 0 / 11 | 0,401 | [1,816 à 2,494] | 1,49e-08 |
| Cumul principal · GET + PUT lié | 30 | [−0,741 à −0,139] | 20 / 0 / 10 | 0,1975 | [1,848 à 2,494] | 1,49e-08 |

Le cumul garde les GET de référence et resserre les bornes uniquement pour les PUT liés de 2.2. Une variante limitée aux cinq candidats uniques conserve les décomptes de signes de la confirmation API obtenus par GET. B24 dans la série principale et B07 dans la série ciblée passent d’indécidable à négatif pour la première absence API et sa confirmation. Ni l’une ni l’autre série ne donne de résultat API significatif au seuil de 5 % depuis l’état borné. Tous les signes CRI restent positifs. Les tests bilatéraux conservateurs utilisent la distribution exacte des permutations de signes, avec correction de Holm sur huit tests par série, cohorte et méthode.

Les six ordres de passage apparaissent dans chaque série P4. Dans les 81 essais, le contrôle préalable dure au moins cinq secondes et le premier PATCH précède la première éviction. Les 162 intervalles de durée des témoins incluent une seconde. Les 729 lectures signées ne comportent aucun état inconnu.
