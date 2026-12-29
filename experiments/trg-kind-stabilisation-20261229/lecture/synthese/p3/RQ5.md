# RQ5 · Taille des vagues et concurrence du contrôleur

**À 80 artefacts, la convergence avec 8 workers est plus courte de 5,87 s en médiane par rapport à 1 worker sur 9 paires comparables.** À 10 s, la proportion confirmée passe de 100,0 % pour des vagues de 10 à 27,5 % pour celles de 80, toutes concurrences confondues.

Sur les 160 vagues prévues, 160 ont démarré. L'analyse principale retient 156 premières tentatives exploitables, dont 74 historiques et 82 de reprise. Elle couvre 5680 des 6000 artefacts lancés. 4 premières tentatives sont invalides. Les 0 vagues non démarrées et les pilotes restent hors des taux.

Le plan distingue quatre contrôles indépendants des pilotes de qualification et des reprises techniques. Ils ciblent les quatre vagues historiques dont le dernier relevé Pods se terminait avant 3 s selon l'horloge UTC. Résultats rejoués pour 4/4 contrôles, dont 4 en première tentative. Succès pour 4/4 et suivi des trois flux pendant au moins 3 s pour 4/4. Ils restent hors des taux et des appariements principaux.

## Confirmations par délai

| Artefacts par vague | Vagues | Artefacts suivis | 5 s | 10 s | 30 s | 60 s |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 40 | 400 | 95,8 % | 100,0 % | 100,0 % | 100,0 % |
| 20 | 40 | 800 | 38,8 % | 100,0 % | 100,0 % | 100,0 % |
| 40 | 40 | 1600 | 19,6 % | 58,9 % | 100,0 % | 100,0 % |
| 80 | 36 | 2880 | 10,3 % | 27,5 % | 99,8 % | 100,0 % |

À 10 s, 2935/5680 artefacts sont confirmés (51,7 %). Si les 320 résultats indéterminés sont tous défavorables ou tous favorables, la proportion parmi les artefacts lancés se situe entre 48,9 % et 54,2 %. La sensibilité qui accepte une reprise valide par ligne donne 50,6 % sur 160 vagues. L’historique récupère ainsi 4 lignes après 5 tentatives invalides. Chaque délai part de la publication propre à l'artefact. Une confirmation acquise dans les 60 s ne démontre pas une absence continue pendant 60 s.

## Comparaisons au sein des blocs

Les colonnes de durée donnent la médiane observée, en secondes. Les différences appariées soustraient le résultat à 1 worker du résultat à 8 workers. Les crochets donnent les IC à 95 %.

| Taille | 1 worker | 2 workers | 4 workers | 8 workers | Paires | Écart en s | Écart à 10 s en points |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 5,25 | 5,00 | 4,75 | 4,50 | 10 | -0,74 [-0,75 à -0,48] | 0,00 [0,00 à 0,00] |
| 20 | 8,63 | 8,03 | 7,75 | 7,42 | 9 | -0,74 [-1,83 à -0,48] | 0,00 [0,00 à 0,00] |
| 40 | 15,15 | 13,54 | 12,42 | 11,94 | 9 | -2,58 [-4,65 à -1,52] | 12,50 [2,50 à 20,00] |
| 80 | 29,81 | 27,85 | 23,94 | 23,52 | 9 | -5,87 [-7,47 à -4,41] | -5,00 [-10,00 à -1,25] |

La convergence de vague va de la première publication à la dernière vérification de tous les artefacts. Les comparaisons exigent une première tentative exploitable de chaque côté, de même taille, même bloc et même version. Les paires incomplètes ou entre versions sont exclues. Le test bilatéral des signes écarte les égalités, avec correction de Holm pour huit contrastes exploratoires. 5 contrastes franchissent le seuil corrigé de 5 %. Les résultats concernent la convergence à 10 artefacts (p ajusté = 0,01562) et la convergence à 20 artefacts (p ajusté = 0,02734) et la convergence à 40 artefacts (p ajusté = 0,02734) et la convergence à 80 artefacts (p ajusté = 0,02734) et la proportion à 10 s à 80 artefacts (p ajusté = 0,03125). Cette correction ne couvre pas les lectures successives des données. Ces petits effectifs limitent la précision, même lorsque toutes les différences ont le même sens.

## Coûts et suivi par série

| Série | Vagues | Trois flux ≥ 3 s | CPU contrôleur en s | RSS maximale en Mio | File en s | Travail en s |
|---|---:|---:|---:|---:|---:|---:|
| 1.0 | 60 | 36 | 0,93 | 40,36 | 0,33 | 0,08 |
| 1.1 | 14 | 11 | 1,30 | 40,50 | 0,60 | 0,06 |
| 2.2 | 82 | 82 | 1,19 | 44,36 | 0,39 | 0,08 |

À 80 artefacts, les moyennes de file et de travail évoluent différemment selon la concurrence.

| Série | Vagues à 1 et 8 workers | File en s, 1 → 8 | Travail en s, 1 → 8 | CPU en s, 1 → 8 |
|---|---:|---:|---:|---:|
| Historique | 4 et 5 | 5,91 → 1,77 | 0,10 → 0,40 | 3,90 → 5,12 |
| Reprise | 5 et 5 | 5,31 → 2,01 | 0,09 → 0,40 | 3,46 → 4,44 |

Les coûts sont des médianes de vague. La RSS est le maximum échantillonné du contrôleur. Les durées de file et de travail sont les moyennes par événement dans chaque vague. La composition des vagues et les fenêtres de mesure diffèrent selon la série. Ces valeurs ne permettent pas d'attribuer un goulot à un composant.

La relecture historique constate trois secondes de suivi sur les trois flux dans 47/74 vagues. La reprise atteint ce seuil dans 82/82 vagues. Sa règle de succès exige trois secondes sur le flux Pods et toutes les confirmations à 60 s. Aucune vague de reprise analysée n'est censurée. Les critères de clôture et l'origine du suivi diffèrent. On conserve les verdicts de chaque série et une sensibilité distincte sur trois flux. Sur ce sous-ensemble, les proportions à 10 s sont 51,7 % dans l'historique et 51,0 % dans la reprise. La synthèse des délais décrit les confirmations observées à la clôture propre à chaque vague. Elle ne constitue pas un taux de réussite protocolaire commun.

Les IC percentiles utilisent 5 000 rééchantillonnages de vagues dans chaque cellule et de différences de blocs pour les contrastes. Les artefacts d'une vague restent groupés. Les intervalles manquent sous deux observations et peuvent être dégénérés avec des valeurs identiques. Une convergence manquante reste absente de la médiane. Les durées complètes mesurées malgré une censure de suivi restent descriptives.
