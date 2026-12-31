# HTTP05 — comparaison nominale

**1/8 paires** dans les fichiers fournis. Qualifications exclues. Une paire comporte deux bras successifs.

## Observations par bras

| Paire | Signal | Placement | Bras | Verdict | Cible sous signal | Cible après décision | Santé locale cible | Témoin distant | Témoin local | Retour |
|---|---|---|---|---|---:|---:|---:|---:|---:|---|
| [01](h5r-01.csv) | Retrait | inter | TRG32 | PASS | 6/240 | 2/236 | 320/320 | 320/320 | 320/320 | oui |
| [01](h5r-01.csv) | Retrait | inter | NeuVector | FAIL | 12/240 | 8/236 | 75/320 | 320/320 | 320/320 | oui |

Les fractions comptent les réponses réussies. Les 240 créneaux centraux durent 60 s. La colonne après décision se limite aux requêtes de ces créneaux commencées avec certitude après le retrait signé. Les trois contrôles couvrent 80 s. Le retour exige cinq réponses distantes consécutives après réautorisation. N/A indique une mesure inapplicable ou sans observation admissible.

## Écarts appariés par signal et placement

Médianes des différences NeuVector moins TRG32 calculées dans chaque paire. Les délais en millisecondes donnent les médianes des bornes inférieure et supérieure, avec le nombre de paires disponibles. Ce sont des bornes de mesure. Les temps censurés ou inconclusifs restent absents des écarts correspondants.

| Signal | Placement | Paires | Δ succès cible /240 | Δ début stable (ms) | Δ confirmation (ms) | Δ retour (ms) | Δ CPU (s) | Δ pic RSS (Mio) |
|---|---|---:|---:|---|---|---|---:|---:|
| Retrait | inter | 1 | +6 | [+1333, +1374] (1/1) | [+1334, +1375] (1/1) | [+5938, +5979] (1/1) | +45,070 | +1345,848 |

## Verdicts et coûts par bras

| Signal | Placement | Bras | PASS / FAIL / CENSORED / INCONCLUSIVE | Pertes locales cible | Pertes témoins | Retours | CPU total (s) | Pic RSS (Mio) | CPU pont (s) | Pic RSS pont (Mio) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| Retrait | inter | TRG32 | 1 / 0 / 0 / 0 | 0/320 | 0/640 | 1/1 | 1,140 | 54,387 | N/A | N/A |
| Retrait | inter | NeuVector | 0 / 1 / 0 / 0 | 245/320 | 0/640 | 1/1 | 46,210 | 1400,234 | 0,040 | 30,633 |

Les coûts sont les médianes des temps CPU cumulés et pics de somme des RSS sur 80 s. TRG32 inclut décision et application cible avec agent embarqué. NeuVector inclut décision, contrôleur, deux Enforcers et pont, hors application cible. Le pont est déjà compris dans le total. Les pics séparés ne s'additionnent pas.

Ces écarts descriptifs portent sur des périmètres différents et incluent l'activité de fond. L'attribution paquet par paquet reste indéterminée. Le cumul vérifie les empreintes des CSV et les doublons de preuves. La vérification des identités entre paires exige le registre privé.

## De la décision à la réponse HTTP

Intervalles en millisecondes, arrondis vers l’extérieur. Le signal est le créneau prévu. Le premier résultat et le cinquième sont les fins de sondes de la première série de cinq pertes consécutives au retrait ou de cinq succès à la levée. Ces bornes décrivent le service observé et ne datent pas un paquet rejeté par une règle précise.

| Paire | Bras | Action | Signal → décision | Décision → commande | Décision → contrôle local | Décision → premier | Décision → cinquième | Signal → cinquième |
|---|---|---|---:|---:|---:|---:|---:|---:|
| [01](h5r-01-delays.csv) | TRG32 | Retrait | [835, 856] | [413, 434] | [414, 435] | [836, 857] | [1834, 1855] | [2680, 2701] |
| [01](h5r-01-delays.csv) | TRG32 | Levée | [1110, 1131] | [811, 832] | [811, 832] | [880, 901] | [1883, 1904] | [3004, 3025] |
| [01](h5r-01-delays.csv) | NeuVector | Retrait | [981, 1002] | [1765, 1786] | [2419, 2440] | [2189, 2210] | [3189, 3210] | [4181, 4202] |
| [01](h5r-01-delays.csv) | NeuVector | Levée | [1650, 1671] | [2469, 2490] | [3108, 3129] | [6842, 6863] | [7842, 7863] | [9502, 9523] |

TRG32 mesure la réception par l’agent et l’écriture locale encadrée. NeuVector mesure l’intention de PATCH du pont et le constat final du contrôleur après relecture. Ces jalons sont distincts. La décision signée ne démontre à elle seule aucun blocage. Le tiret indique une valeur inapplicable ou non observée. Le détail des phases et des coûts figure en nanosecondes et octets dans les tableaux liés.

Les identifiants « -h5r » appartiennent uniquement à cette série. Les qualifications, HTTP04 et les reprises R1/R2 restent hors de ce dénominateur. Les empreintes des fichiers publics permettent de contrôler leur cohérence. Seules les deux copies privées de chaque bras permettent de vérifier les signatures et de recalculer les observations.

Contrôleur sha256:e3d9a9f279e3ccf5c6edd1420d3c5e0fd6fec0b7744fcedddc04093915b48466. Image commune sha256:1cbd401b8cf043510bd84bfbd984d2ecc421f03036b739d413e1d5a52ccbe133. Outils 865c8cb587e04ac53f53c3b2ffcbfac8a746c54d81342ac7616e9938f572bddb.

HTTP05-R. Cette édition sépare la reprise après interruption technique avant le trafic de la première exécution de son bras apparié. Les journaux d’origine restent réservés. Aucun résultat nominal H5 ne contribue à ce tableau.

Transport H5-Pool. Les deux bras utilisent le même contrôle initial. Sur le bras NeuVector avec retrait, chaque action exige trois instantanés distincts, chacun formé de sept lectures Kubernetes fraîches. Les cinq lectures du milieu sont lancées en parallèle. Le temps écoulé inclut leur traitement côté gestion. Le nombre de connexions TLS réellement réutilisées sur AKS n’est pas instrumenté. Les coûts CPU des Pods ne couvrent pas le proxy de gestion. Aucun gain causal ne se déduit d’une comparaison avec les qualifications.

SHA-256 du transport b39da6270c6b82eb4a37a89f07f05d4b09be6bd103d36146346f1ce3e59f25c1. SHA-256 du lanceur 49df788c2dbb74a663741d685193c46a6fbe4cef0a478473026734b62b82d3e7.
