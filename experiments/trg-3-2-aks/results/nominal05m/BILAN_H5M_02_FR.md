# HTTP05 — comparaison nominale

**1/8 paires** dans les fichiers fournis. Qualifications exclues. Une paire comporte deux bras successifs.

## Observations par bras

| Paire | Signal | Placement | Bras | Verdict | Cible sous signal | Cible après décision | Santé locale cible | Témoin distant | Témoin local | Retour |
|---|---|---|---|---|---:|---:|---:|---:|---:|---|
| [02](h5m-02.csv) | Retrait | intra | NeuVector | FAIL | 11/240 | 9/238 | 72/320 | 320/320 | 320/320 | oui |
| [02](h5m-02.csv) | Retrait | intra | TRG32 | PASS | 5/240 | 3/238 | 320/320 | 320/320 | 320/320 | oui |

Les fractions comptent les réponses réussies. Les 240 créneaux centraux durent 60 s. La colonne après décision se limite aux requêtes de ces créneaux commencées avec certitude après le retrait signé. Les trois contrôles couvrent 80 s. Le retour exige cinq réponses distantes consécutives après réautorisation. N/A indique une mesure inapplicable ou sans observation admissible.

## Écarts appariés par signal et placement

Médianes des différences NeuVector moins TRG32 calculées dans chaque paire. Les délais en millisecondes donnent les médianes des bornes inférieure et supérieure, avec le nombre de paires disponibles. Ce sont des bornes de mesure. Les temps censurés ou inconclusifs restent absents des écarts correspondants.

| Signal | Placement | Paires | Δ succès cible /240 | Δ début stable (ms) | Δ confirmation (ms) | Δ retour (ms) | Δ CPU (s) | Δ pic RSS (Mio) |
|---|---|---:|---:|---|---|---|---:|---:|
| Retrait | intra | 1 | +6 | [+1506, +1547] (1/1) | [+1507, +1548] (1/1) | [+8481, +8522] (1/1) | +44,000 | +1364,199 |

## Verdicts et coûts par bras

| Signal | Placement | Bras | PASS / FAIL / CENSORED / INCONCLUSIVE | Pertes locales cible | Pertes témoins | Retours | CPU total (s) | Pic RSS (Mio) | CPU pont (s) | Pic RSS pont (Mio) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| Retrait | intra | TRG32 | 1 / 0 / 0 / 0 | 0/320 | 0/640 | 1/1 | 1,080 | 54,633 | N/A | N/A |
| Retrait | intra | NeuVector | 0 / 1 / 0 / 0 | 248/320 | 0/640 | 1/1 | 45,080 | 1418,832 | 0,040 | 30,938 |

Les coûts sont les médianes des temps CPU cumulés et pics de somme des RSS sur 80 s. TRG32 inclut décision et application cible avec agent embarqué. NeuVector inclut décision, contrôleur, deux Enforcers et pont, hors application cible. Le pont est déjà compris dans le total. Les pics séparés ne s'additionnent pas.

Ces écarts descriptifs portent sur des périmètres différents et incluent l'activité de fond. L'attribution paquet par paquet reste indéterminée. Le cumul vérifie les empreintes des CSV et les doublons de preuves. La vérification des identités entre paires exige le registre privé.

## De la décision à la réponse HTTP

Intervalles en millisecondes, arrondis vers l’extérieur. Le signal est le créneau prévu. Le premier résultat et le cinquième sont les fins de sondes de la première série de cinq pertes consécutives au retrait ou de cinq succès à la levée. Ces bornes décrivent le service observé et ne datent pas un paquet rejeté par une règle précise.

| Paire | Bras | Action | Signal → décision | Décision → commande | Décision → contrôle local | Décision → premier | Décision → cinquième | Signal → cinquième |
|---|---|---|---:|---:|---:|---:|---:|---:|
| [02](h5m-02-delays.csv) | NeuVector | Retrait | [417, 438] | [2008, 2029] | [2927, 2948] | [2504, 2525] | [3506, 3527] | [3933, 3954] |
| [02](h5m-02-delays.csv) | NeuVector | Levée | [928, 949] | [3495, 3516] | [4301, 4322] | [9812, 9833] | [10812, 10833] | [11750, 11771] |
| [02](h5m-02-delays.csv) | TRG32 | Retrait | [443, 464] | [717, 738] | [718, 739] | [977, 998] | [1978, 1999] | [2431, 2452] |
| [02](h5m-02-delays.csv) | TRG32 | Levée | [1929, 1950] | [1250, 1271] | [1251, 1272] | [1310, 1331] | [2311, 2332] | [4250, 4271] |

TRG32 mesure la réception par l’agent et l’écriture locale encadrée. NeuVector mesure l’intention de PATCH du pont et le constat final du contrôleur après relecture. Ces jalons sont distincts. La décision signée ne démontre à elle seule aucun blocage. Le tiret indique une valeur inapplicable ou non observée. Le détail des phases et des coûts figure en nanosecondes et octets dans les tableaux liés.

Les identifiants « -h5m » appartiennent uniquement à cette série. Les qualifications, HTTP04 et les reprises R1/R2 restent hors de ce dénominateur. Les empreintes des fichiers publics permettent de contrôler leur cohérence. Seules les deux copies privées de chaque bras permettent de vérifier les signatures et de recalculer les observations.

Contrôleur sha256:b254390ad08b35971f494c06eac820a8f5382b039e97746b1594b7197c09c2f6. Image commune sha256:0b73af8f862025670d3875c9018120d8cef99618deabf7d8aae9ef8a10b1c737. Outils 809568104743b7fc8117f46c72b8c64e49457ccaa3fef962891f95a8fa6c01d1.

HTTP05-M. Les deux bras utilisent les mêmes images. Cette comparaison supplémentaire reste séparée des éditions H5 et H5R. Les observations et journaux d’origine sont conservés sans reclassement. Aucune extrapolation à partir de cette seule paire.

Transport H5-Pool. Les deux bras utilisent le même contrôle initial. Sur le bras NeuVector avec retrait, chaque action exige trois instantanés distincts, chacun formé de sept lectures Kubernetes fraîches. Les cinq lectures du milieu sont lancées en parallèle. Le temps écoulé inclut leur traitement côté gestion. Le nombre de connexions TLS réellement réutilisées sur AKS n’est pas instrumenté. Les coûts CPU des Pods ne couvrent pas le proxy de gestion. Aucun gain causal ne se déduit d’une comparaison avec les qualifications.

SHA-256 du transport 0440eb581291637134546afcd43507ace03c05256fc799b60bd2d304d73317b5. SHA-256 du lanceur 24aa5093473f1d42466e0466866c8b00fbc56d803eb3c2e0d3ee8d116e31f529.
