# HTTP05 sur AKS, comparaisons par paire

**8/8 paires vérifiées publiquement**, soit 16/16 bras. Chaque rang contribue au plus une fois. H5X, les qualifications et les tentatives interrompues restent hors décompte.

| Rang | Édition | Signal | Placement | Premier bras | Verdict TRG32 | Verdict NeuVector | Délais |
|---|---|---|---|---|---|---|---|
| [01](../nominal05r/h5r-01.csv) | H5R | Retrait | inter | TRG32 | PASS | FAIL | [CSV](../nominal05r/h5r-01-delays.csv) |
| [02](../nominal05m/h5m-02.csv) | H5M | Retrait | intra | NeuVector | PASS | FAIL | [CSV](../nominal05m/h5m-02-delays.csv) |
| [03](../nominal05/h5-03.csv) | H5 | Retrait | inter | NeuVector | PASS | FAIL | [CSV](../nominal05/h5-03-delays.csv) |
| [04](../nominal05/h5-04.csv) | H5 | Témoin | intra | TRG32 | PASS | PASS | [CSV](../nominal05/h5-04-delays.csv) |
| [05](../nominal05/h5-05.csv) | H5 | Retrait | inter | TRG32 | PASS | FAIL | [CSV](../nominal05/h5-05-delays.csv) |
| [06](../nominal05/h5-06.csv) | H5 | Témoin | inter | NeuVector | PASS | PASS | [CSV](../nominal05/h5-06-delays.csv) |
| [07](../nominal05/h5-07.csv) | H5 | Retrait | intra | TRG32 | PASS | FAIL | [CSV](../nominal05/h5-07-delays.csv) |
| [08](../nominal05r/h5r-08.csv) | H5R | Retrait | intra | NeuVector | PASS | FAIL | [CSV](../nominal05r/h5r-08-delays.csv) |

## Continuité et coûts par bras

| Édition | Signal | Placement | Bras | n | PASS / FAIL / censuré / inconclusif | Cible sous signal | Après décision | Pertes santé cible | Pertes témoin distant | Pertes témoin local | Rétablis | CPU (s) | Dont pont (s) | Pic RSS (Mio) |
|---|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| H5 | Retrait | inter | TRG32 | 2 | 2 / 0 / 0 / 0 | 11/480 | 5/474 | 0/640 | 0/640 | 0/640 | 2/2 | 1,120 | — | 53,449 |
| H5 | Retrait | inter | NeuVector | 2 | 0 / 2 / 0 / 0 | 23/480 | 19/476 | 485/640 | 0/640 | 0/640 | 2/2 | 36,910 | 0,050 | 1359,064 |
| H5 | Retrait | intra | TRG32 | 1 | 1 / 0 / 0 / 0 | 5/240 | 2/237 | 0/320 | 0/320 | 0/320 | 1/1 | 1,040 | — | 54,477 |
| H5 | Retrait | intra | NeuVector | 1 | 0 / 1 / 0 / 0 | 12/240 | 10/238 | 240/320 | 0/320 | 0/320 | 1/1 | 36,200 | 0,040 | 1338,141 |
| H5 | Témoin | inter | TRG32 | 1 | 1 / 0 / 0 / 0 | 240/240 | — | 0/320 | 0/320 | 0/320 | — | 1,230 | — | 54,008 |
| H5 | Témoin | inter | NeuVector | 1 | 1 / 0 / 0 / 0 | 240/240 | — | 0/320 | 0/320 | 0/320 | — | 33,670 | 0,000 | 1345,656 |
| H5 | Témoin | intra | TRG32 | 1 | 1 / 0 / 0 / 0 | 240/240 | — | 0/320 | 0/320 | 0/320 | — | 1,240 | — | 54,000 |
| H5 | Témoin | intra | NeuVector | 1 | 1 / 0 / 0 / 0 | 240/240 | — | 0/320 | 0/320 | 0/320 | — | 37,880 | 0,000 | 1364,984 |
| H5M | Retrait | intra | TRG32 | 1 | 1 / 0 / 0 / 0 | 5/240 | 3/238 | 0/320 | 0/320 | 0/320 | 1/1 | 1,080 | — | 54,633 |
| H5M | Retrait | intra | NeuVector | 1 | 0 / 1 / 0 / 0 | 11/240 | 9/238 | 248/320 | 0/320 | 0/320 | 1/1 | 45,080 | 0,040 | 1418,832 |
| H5R | Retrait | inter | TRG32 | 1 | 1 / 0 / 0 / 0 | 6/240 | 2/236 | 0/320 | 0/320 | 0/320 | 1/1 | 1,140 | — | 54,387 |
| H5R | Retrait | inter | NeuVector | 1 | 0 / 1 / 0 / 0 | 12/240 | 8/236 | 245/320 | 0/320 | 0/320 | 1/1 | 46,210 | 0,040 | 1400,234 |
| H5R | Retrait | intra | TRG32 | 1 | 1 / 0 / 0 / 0 | 5/240 | 1/236 | 0/320 | 0/320 | 0/320 | 1/1 | 1,170 | — | 53,891 |
| H5R | Retrait | intra | NeuVector | 1 | 0 / 1 / 0 / 0 | 12/240 | 10/238 | 246/320 | 0/320 | 0/320 | 1/1 | 36,790 | 0,050 | 1369,395 |

La cible compte les réponses réussies sur les 240 créneaux centraux (60 s) et le sous-ensemble commencé avec certitude après la décision. Les pertes des trois contrôles portent sur 320 créneaux chacun (80 s). Les requêtes d’un bras ne sont pas des répétitions indépendantes.

## Différences appariées, NeuVector moins TRG32

| Édition | Signal | Placement | Paires | Δ succès cible /240 | Δ début stable (ms) | Δ confirmation (ms) | Δ retour (ms) | Δ CPU (s) | Δ pic RSS (Mio) |
|---|---|---|---:|---:|---|---|---|---:|---:|
| H5 | Retrait | inter | 2 | +6 | [+1675, +1716] (2/2) | [+1675, +1716] (2/2) | [+7854, +7895] (2/2) | +35,790 | +1305,615 |
| H5 | Retrait | intra | 1 | +7 | [+1880, +1921] (1/1) | [+1880, +1921] (1/1) | [+6045, +6086] (1/1) | +35,160 | +1283,664 |
| H5 | Témoin | inter | 1 | +0 | — | — | — | +32,440 | +1291,648 |
| H5 | Témoin | intra | 1 | +0 | — | — | — | +36,640 | +1310,984 |
| H5M | Retrait | intra | 1 | +6 | [+1506, +1547] (1/1) | [+1507, +1548] (1/1) | [+8481, +8522] (1/1) | +44,000 | +1364,199 |
| H5R | Retrait | inter | 1 | +6 | [+1333, +1374] (1/1) | [+1334, +1375] (1/1) | [+5938, +5979] (1/1) | +45,070 | +1345,848 |
| H5R | Retrait | intra | 1 | +7 | [+2085, +2126] (1/1) | [+2084, +2125] (1/1) | [+5974, +6015] (1/1) | +35,620 | +1315,504 |

Les médianes sont calculées sur les différences au sein des paires, sans fusionner les éditions. Les intervalles soustraient les bornes opposées puis arrondissent les médianes vers l’extérieur. Ils expriment l’incertitude temporelle. Le dénominateur précise combien de paires documentent chaque délai.

Les premières et cinquièmes pertes HTTP consécutives sont datées depuis la décision de retrait. Le retour exige cinq réponses successives depuis la réautorisation. Les échecs valides sont conservés. Une mesure absente ou inapplicable est indiquée par un tiret. L’attribution à un rejet réseau précis reste indéterminée.

Les coûts par bras sont les médianes sur 80 s. TRG32 inclut décision et application cible avec agent embarqué. NeuVector inclut décision, contrôleur, deux Enforcers et pont, hors application cible. Le CPU du pont est déjà inclus. Les pics RSS des composants ne s’additionnent pas. Ces périmètres différents incluent le bruit de fond et excluent le proxy de gestion.

Le calcul contrôle les projections et leurs empreintes avec les lecteurs publics de chaque édition. Les signatures et l’indépendance des identités entre paires nécessitent les archives privées. Le faible effectif ne justifie aucune conclusion générale de supériorité.
