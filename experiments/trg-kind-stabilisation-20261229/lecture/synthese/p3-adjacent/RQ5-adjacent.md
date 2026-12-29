# RQ5 · Comparaisons entre niveaux de concurrence adjacents

**À 40 artefacts, le passage de 2 à 4 workers donne une différence médiane de −1,09 s pour la convergence** sur 10 paires (p ajusté = 0,02930).

Un seul des 60 contrastes franchit le seuil ajusté de 5 % dans sa famille.

Les 156 premières tentatives exploitables fournissent 112 paires sur 120. Les 4 premières tentatives invalides laissent 6 paires indéterminées. Les 2 paires entre versions différentes sont écartées. Les pilotes et les 4 contrôles indépendants restent hors de ces calculs.

On soustrait la mesure initiale de celle au niveau supérieur, à taille, bloc et version identiques. Une durée négative indique une convergence plus rapide. La durée va de la première publication à la dernière vérification de la vague. Les proportions se calculent depuis la publication de chaque artefact. Le tableau donne les médianes des différences et le p ajusté de la durée.

| Taille | Workers | Paires | Δ durée (s) | IC à 95 % (s) | p de Holm | Δ à 10 s (points) |
|---:|:---:|---:|---:|---:|---:|---:|
| 10 | 1 → 2 | 10 | −0,25 | [−0,50 à −0,12] | 1,00000 | 0,00 |
| 10 | 2 → 4 | 10 | −0,39 | [−0,50 à −0,002] | 1,00000 | 0,00 |
| 10 | 4 → 8 | 10 | −0,13 | [−0,25 à 0,12] | 1,00000 | 0,00 |
| 20 | 1 → 2 | 10 | −0,57 | [−1,00 à −0,20] | 1,00000 | 0,00 |
| 20 | 2 → 4 | 10 | −0,41 | [−0,79 à 0,12] | 1,00000 | 0,00 |
| 20 | 4 → 8 | 9 | −0,40 | [−0,91 à 0,78] | 1,00000 | 0,00 |
| 40 | 1 → 2 | 10 | −1,35 | [−2,24 à −0,42] | 0,27930 | −3,75 |
| 40 | 2 → 4 | 10 | −1,09 | [−1,92 à −0,51] | 0,02930 | 6,25 |
| 40 | 4 → 8 | 9 | −0,36 | [−0,81 à 0,17] | 1,00000 | 5,00 |
| 80 | 1 → 2 | 8 | −2,25 | [−3,68 à −1,44] | 0,11719 | 0,00 |
| 80 | 2 → 4 | 8 | −3,63 | [−4,38 à −1,14] | 0,11719 | 0,00 |
| 80 | 4 → 8 | 8 | −0,43 | [−0,83 à 0,19] | 1,00000 | −1,25 |

Le test exact bilatéral des signes exclut les égalités (p = 1 si toutes les différences sont nulles). Pour appliquer Holm à taille fixée, nous avons regroupé les trois transitions et les cinq critères, soit la convergence et les proportions à 5, 10, 30 et 60 s. Ce choix de 15 tests par taille précise l’avenant lors de l’analyse. La correction ne couvre ni les autres tailles, ni les comparaisons directes de 1 à 8 workers, ni les lectures successives. Les IC percentiles ponctuels reposent sur 5 000 tirages avec remise de blocs entiers dans chaque contraste. Les effectifs restent faibles.

Exiger au moins trois secondes sur les trois flux laisse 80 paires de premières tentatives. Avec les relances, sans ce filtre et sans double compte, on obtient 116. Les règles de clôture diffèrent selon la série. Les CSV détaillent les deux séries, ces sensibilités, les taux en fractions et chaque exclusion. Ils donnent aussi une borne haute du p ajusté en autorisant tout signe pour les paires indéterminées et, séparément, une correction limitée aux trois transitions de chaque critère à titre exploratoire.
