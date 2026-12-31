# HTTP05 — comparaison nominale

**1/8 paires** dans les fichiers fournis. Qualifications exclues. Une paire comporte deux bras successifs.

## Observations par bras

| Paire | Signal | Placement | Bras | Verdict | Cible sous signal | Cible après décision | Santé locale cible | Témoin distant | Témoin local | Retour |
|---|---|---|---|---|---:|---:|---:|---:|---:|---|
| [08](h5r-08.csv) | Retrait | intra | NeuVector | FAIL | 12/240 | 10/238 | 74/320 | 320/320 | 320/320 | oui |
| [08](h5r-08.csv) | Retrait | intra | TRG32 | PASS | 5/240 | 1/236 | 320/320 | 320/320 | 320/320 | oui |

Les fractions comptent les réponses réussies. Les 240 créneaux centraux durent 60 s. La colonne après décision se limite aux requêtes de ces créneaux commencées avec certitude après le retrait signé. Les trois contrôles couvrent 80 s. Le retour exige cinq réponses distantes consécutives après réautorisation. N/A indique une mesure inapplicable ou sans observation admissible.

## Écarts appariés par signal et placement

Médianes des différences NeuVector moins TRG32 calculées dans chaque paire. Les délais en millisecondes donnent les médianes des bornes inférieure et supérieure, avec le nombre de paires disponibles. Ce sont des bornes de mesure. Les temps censurés ou inconclusifs restent absents des écarts correspondants.

| Signal | Placement | Paires | Δ succès cible /240 | Δ début stable (ms) | Δ confirmation (ms) | Δ retour (ms) | Δ CPU (s) | Δ pic RSS (Mio) |
|---|---|---:|---:|---|---|---|---:|---:|
| Retrait | intra | 1 | +7 | [+2085, +2126] (1/1) | [+2084, +2125] (1/1) | [+5974, +6015] (1/1) | +35,620 | +1315,504 |

## Verdicts et coûts par bras

| Signal | Placement | Bras | PASS / FAIL / CENSORED / INCONCLUSIVE | Pertes locales cible | Pertes témoins | Retours | CPU total (s) | Pic RSS (Mio) | CPU pont (s) | Pic RSS pont (Mio) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| Retrait | intra | TRG32 | 1 / 0 / 0 / 0 | 0/320 | 0/640 | 1/1 | 1,170 | 53,891 | N/A | N/A |
| Retrait | intra | NeuVector | 0 / 1 / 0 / 0 | 246/320 | 0/640 | 1/1 | 36,790 | 1369,395 | 0,050 | 31,031 |

Les coûts sont les médianes des temps CPU cumulés et pics de somme des RSS sur 80 s. TRG32 inclut décision et application cible avec agent embarqué. NeuVector inclut décision, contrôleur, deux Enforcers et pont, hors application cible. Le pont est déjà compris dans le total. Les pics séparés ne s'additionnent pas.

Ces écarts descriptifs portent sur des périmètres différents et incluent l'activité de fond. L'attribution paquet par paquet reste indéterminée. Le cumul vérifie les empreintes des CSV et les doublons de preuves. La vérification des identités entre paires exige le registre privé.

## De la décision à la réponse HTTP

Intervalles en millisecondes, arrondis vers l’extérieur. Le signal est le créneau prévu. Le premier résultat et le cinquième sont les fins de sondes de la première série de cinq pertes consécutives au retrait ou de cinq succès à la levée. Ces bornes décrivent le service observé et ne datent pas un paquet rejeté par une règle précise.

| Paire | Bras | Action | Signal → décision | Décision → commande | Décision → contrôle local | Décision → premier | Décision → cinquième | Signal → cinquième |
|---|---|---|---:|---:|---:|---:|---:|---:|
| [08](h5r-08-delays.csv) | NeuVector | Retrait | [429, 450] | [2233, 2254] | [2813, 2834] | [2741, 2762] | [3740, 3761] | [4180, 4201] |
| [08](h5r-08-delays.csv) | NeuVector | Levée | [1618, 1639] | [2537, 2558] | [3110, 3131] | [7622, 7643] | [8623, 8644] | [10251, 10272] |
| [08](h5r-08-delays.csv) | TRG32 | Retrait | [785, 806] | [428, 449] | [429, 450] | [635, 656] | [1636, 1657] | [2431, 2452] |
| [08](h5r-08-delays.csv) | TRG32 | Levée | [862, 883] | [1500, 1521] | [1501, 1522] | [1628, 1649] | [2628, 2649] | [3500, 3521] |

TRG32 mesure la réception par l’agent et l’écriture locale encadrée. NeuVector mesure l’intention de PATCH du pont et le constat final du contrôleur après relecture. Ces jalons sont distincts. La décision signée ne démontre à elle seule aucun blocage. Le tiret indique une valeur inapplicable ou non observée. Le détail des phases et des coûts figure en nanosecondes et octets dans les tableaux liés.

Les identifiants « -h5r » appartiennent uniquement à cette série. Les qualifications, HTTP04 et les reprises R1/R2 restent hors de ce dénominateur. Les empreintes des fichiers publics permettent de contrôler leur cohérence. Seules les deux copies privées de chaque bras permettent de vérifier les signatures et de recalculer les observations.

Contrôleur sha256:e3d9a9f279e3ccf5c6edd1420d3c5e0fd6fec0b7744fcedddc04093915b48466. Image commune sha256:1cbd401b8cf043510bd84bfbd984d2ecc421f03036b739d413e1d5a52ccbe133. Outils 865c8cb587e04ac53f53c3b2ffcbfac8a746c54d81342ac7616e9938f572bddb.

HTTP05-R. Le premier bras H5 reste conservé. Le second a échoué avant mesure. Le lecteur H5M a ensuite expiré sous trafic au premier bras. Les deux nouveaux bras H5R emploient les mêmes images et seuls leurs résultats sont appariés ici.

Transport H5-Pool. Les deux bras utilisent le même contrôle initial. Sur le bras NeuVector avec retrait, chaque action exige trois instantanés distincts, chacun formé de sept lectures Kubernetes fraîches. Les cinq lectures du milieu sont lancées en parallèle. Le temps écoulé inclut leur traitement côté gestion. Le nombre de connexions TLS réellement réutilisées sur AKS n’est pas instrumenté. Les coûts CPU des Pods ne couvrent pas le proxy de gestion. Aucun gain causal ne se déduit d’une comparaison avec les qualifications.

SHA-256 du transport b39da6270c6b82eb4a37a89f07f05d4b09be6bd103d36146346f1ce3e59f25c1. SHA-256 du lanceur f9a0c94fcdc6ddc1003f190eb416b02df2817d38f479a2898a40b38a825bb0c4.
