# HTTP05 — comparaison nominale

**1/8 paires** dans les fichiers fournis. Qualifications exclues. Une paire comporte deux bras successifs.

## Observations par bras

| Paire | Signal | Placement | Bras | Verdict | Cible sous signal | Cible après décision | Santé locale cible | Témoin distant | Témoin local | Retour |
|---|---|---|---|---|---:|---:|---:|---:|---:|---|
| [05](h5-05.csv) | Retrait | inter | TRG32 | PASS | 5/240 | 3/238 | 320/320 | 320/320 | 320/320 | oui |
| [05](h5-05.csv) | Retrait | inter | NeuVector | FAIL | 11/240 | 9/238 | 77/320 | 320/320 | 320/320 | oui |

Les fractions comptent les réponses réussies. Les 240 créneaux centraux durent 60 s. La colonne après décision se limite aux requêtes de ces créneaux commencées avec certitude après le retrait signé. Les trois contrôles couvrent 80 s. Le retour exige cinq réponses distantes consécutives après réautorisation. N/A indique une mesure inapplicable ou sans observation admissible.

## Écarts appariés par signal et placement

Médianes des différences NeuVector moins TRG32 calculées dans chaque paire. Les délais en millisecondes donnent les médianes des bornes inférieure et supérieure, avec le nombre de paires disponibles. Ce sont des bornes de mesure. Les temps censurés ou inconclusifs restent absents des écarts correspondants.

| Signal | Placement | Paires | Δ succès cible /240 | Δ début stable (ms) | Δ confirmation (ms) | Δ retour (ms) | Δ CPU (s) | Δ pic RSS (Mio) |
|---|---|---:|---:|---|---|---|---:|---:|
| Retrait | inter | 1 | +6 | [+1431, +1472] (1/1) | [+1431, +1472] (1/1) | [+7862, +7903] (1/1) | +35,720 | +1315,090 |

## Verdicts et coûts par bras

| Signal | Placement | Bras | PASS / FAIL / CENSORED / INCONCLUSIVE | Pertes locales cible | Pertes témoins | Retours | CPU total (s) | Pic RSS (Mio) | CPU pont (s) | Pic RSS pont (Mio) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| Retrait | inter | TRG32 | 1 / 0 / 0 / 0 | 0/320 | 0/640 | 1/1 | 1,180 | 53,730 | N/A | N/A |
| Retrait | inter | NeuVector | 0 / 1 / 0 / 0 | 243/320 | 0/640 | 1/1 | 36,900 | 1368,820 | 0,050 | 30,789 |

Les coûts sont les médianes des temps CPU cumulés et pics de somme des RSS sur 80 s. TRG32 inclut décision et application cible avec agent embarqué. NeuVector inclut décision, contrôleur, deux Enforcers et pont, hors application cible. Le pont est déjà compris dans le total. Les pics séparés ne s'additionnent pas.

Ces écarts descriptifs portent sur des périmètres différents et incluent l'activité de fond. L'attribution paquet par paquet reste indéterminée. Le cumul vérifie les empreintes des CSV et les doublons de preuves. La vérification des identités entre paires exige le registre privé.

## De la décision à la réponse HTTP

Intervalles en millisecondes, arrondis vers l’extérieur. Le signal est le créneau prévu. Le premier résultat et le cinquième sont les fins de sondes de la première série de cinq pertes consécutives au retrait ou de cinq succès à la levée. Ces bornes décrivent le service observé et ne datent pas un paquet rejeté par une règle précise.

| Paire | Bras | Action | Signal → décision | Décision → commande | Décision → contrôle local | Décision → premier | Décision → cinquième | Signal → cinquième |
|---|---|---|---:|---:|---:|---:|---:|---:|
| [05](h5-05-delays.csv) | TRG32 | Retrait | [324, 345] | [763, 784] | [764, 785] | [1096, 1117] | [2096, 2117] | [2430, 2451] |
| [05](h5-05-delays.csv) | TRG32 | Levée | [1099, 1120] | [1285, 1306] | [1285, 1306] | [1393, 1414] | [2409, 2430] | [3518, 3539] |
| [05](h5-05-delays.csv) | NeuVector | Retrait | [372, 393] | [2222, 2243] | [2853, 2874] | [2548, 2569] | [3548, 3569] | [3931, 3952] |
| [05](h5-05-delays.csv) | NeuVector | Levée | [1711, 1732] | [1496, 1517] | [2140, 2161] | [9282, 9303] | [10292, 10313] | [12013, 12034] |

TRG32 mesure la réception par l’agent et l’écriture locale encadrée. NeuVector mesure l’intention de PATCH du pont et le constat final du contrôleur après relecture. Ces jalons sont distincts. La décision signée ne démontre à elle seule aucun blocage. Le tiret indique une valeur inapplicable ou non observée. Le détail des phases et des coûts figure en nanosecondes et octets dans les tableaux liés.

Les identifiants « -h5 » appartiennent uniquement à cette série. Les qualifications, HTTP04 et les reprises R1/R2 restent hors de ce dénominateur. Les empreintes des fichiers publics permettent de contrôler leur cohérence. Seules les deux copies privées de chaque bras permettent de vérifier les signatures et de recalculer les observations.

Contrôleur sha256:e0cbe61abcfbb584463e0323ad9e4d9fe32ef08afb5706ec14edf576a9e2c66f. Image commune sha256:fa78c7943b5c53e5aebf73b389f20a250015bbfb4d22355b066b2a548d50cc8b. Outils f0f27942768fe1f712358468fe29f7d2888477ff18cf1f7be206ee475396fb16.

Transport H5-Pool. Les deux bras utilisent le même contrôle initial. Sur le bras NeuVector avec retrait, chaque action exige trois instantanés distincts, chacun formé de sept lectures Kubernetes fraîches. Les cinq lectures du milieu sont lancées en parallèle. Le temps écoulé inclut leur traitement côté gestion. Le nombre de connexions TLS réellement réutilisées sur AKS n’est pas instrumenté. Les coûts CPU des Pods ne couvrent pas le proxy de gestion. Aucun gain causal ne se déduit d’une comparaison avec les qualifications.

SHA-256 du transport 9e9daffbe1a25b1a7f9041f70a4ef859f93c1f2d15b67802bb460ab52eb2933f. SHA-256 du lanceur 26b3c4501ba0290d6af0c8a62c6ad13683014a8b6e427826595383b2ca6ce06d.
