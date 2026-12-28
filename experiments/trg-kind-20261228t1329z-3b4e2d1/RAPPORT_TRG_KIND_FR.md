# TRG sur kind · Rapport de vérification du 28 décembre 2026

**184 unités sur 420 ont un résultat, dont 30 défavorables.** Les deux lancements de reprise ont été refusés avant la création des clusters. Le compteur supplémentaire reste à 0/39. Le contrôle de complétude renvoie 2. Les données de cette note sont celles du rejeu et des calculs indépendants. Aucun résultat expérimental nouveau n’entre dans les tableaux.

[État et commandes de reprise](STATUS.md) · [Validation](VALIDATION.md) · [Plan intégral](coverage.csv) · [Tentatives](attempts.csv) · [Unités manquantes](missing.csv) · [Contrôles supplémentaires](supplementary.csv) · [Anomalies](derived/anomalies.csv)

![Couverture du plan](figures/couverture.svg)

## Couverture, mesure et portée scientifique

| Série | Couverture du plan | Qualité des mesures | Conclusion |
|---|---|---|---|
| P1 longue | 5/10 | 4/5 atteignent 60 s sur cinq flux. Deux remplacements, dont un dans les quatre suivis stricts | Des retours sont observés. La fin de toute exécution reste indéterminée dans les cas censurés. |
| P2 | 0/40 | 0/2 pilotes Cilium. Aucune attribution réseau sur le lab | Effet de la quarantaine indéterminé |
| P3 | 78/160 | 74 premières tentatives exploitables. Quatre suivis trop courts même à la fin de la lecture | Dégradation descriptive avec la taille. Gain marginal de concurrence incertain |
| P4 et P1 courte | 45/90 | 15 triplets API et CRI dont 14 sans reprise. Fin Linux globale confirmée dans 35 essais | Inversion observée depuis t0 sur les deux critères symétriques. Dépendance à l’origine du délai |
| P5 | 56/120 bras | 28/60 paires. 55/56 rapprochements nominaux | Bénéfice à coût comparable indéterminé aux deux budgets |

Le plan principal de décembre représente 184/380. Les 40 emplacements de P2 ont leur propre ordre. Le total de 43,81 % décrit l’avancement opérationnel de plusieurs types d’unités. L’inférence utilise les blocs, les vagues ou les paires. Les 45 essais courts partagés comptent une seule fois. La graine est 20261227.

Parmi les 190 tentatives principales, 154 ont le statut `ok`, 30 le statut `failed` et six le statut `invalid`. Les 28 remplacements courts et deux longs restent des observations. Sur les 184 premières tentatives, 150 sont `ok`, 29 `failed` et cinq `invalid`. Les six tentatives suivantes comprennent une deuxième invalidation de p3-04-80-4. Les reprises conservent le lien à leur prédécesseur. Les pilotes, les calibrations et les contrôles supplémentaires sont isolés.

## RQ1 · Décalages entre sources

Les [extractions horodatées](history/timestamps.csv), [entrées Rekor](history/rekor.csv), [paires de sources](derived/rq1-pairs.csv) et [résultats historiques](derived/historical.json) documentent les événements et les absences. Le recalcul local des 63 entrées du manifeste historique retrouve les empreintes attendues. Les 370 identifiants v4 et les 90 v5 demeurent séparés du plan kind.

| Événements comparés | n | Médiane en s | IC descriptif à 95 % en s |
|---|---:|---:|---:|
| Intégration Rekor moins début de validité du certificat | 944 | 18 | 16 à 20,5 |
| Publication NVD moins OSV | 274 | 1 056,1965 | 0,457 à 1 977,940 |
| Publication GHSA moins OSV, tous les cas | 253 | 86 422 | 66 673 à 88 228 |
| GHSA moins OSV, hors publications GHSA de mai 2022 | 155 | 11 304,562 | 9 344,613 à 24 924,618 |

Sur 1 000 entrées Rekor, 56 sont dépourvues de certificat exploitable. Les 900 observations de recherche concernent 300 CVE. OSV compte 275 réponses datées et 25 absences, GHSA 277 et 23, NVD 298, une absence et une erreur. Deux différences GHSA négatives restent incluses. Les 98 paires de mai 2022 ont une médiane de 97 937 596,942 s. **Le décalage GHSA dépend fortement du filtre.** Les dates de publication et la révocation contrôlée par TRG décrivent des événements distincts. Aucune somme de ces délais ne mesure un parcours réel de bout en bout.

## RQ2 · Comment se décompose le délai de révocation ?

Le contrôleur fixe le marqueur de transition en début de réconciliation. Il collecte ensuite les preuves, décide, demande l’action et écrit le statut. L’éviction TRG demande zéro réplique avant de solliciter les évictions des Pods listés. Les traces montrent cet ordre de requêtes dans 50/50 essais. Un seul PUT historique sur 50 est attribuable sans ambiguïté. Les autres bornes de persistance viennent des GET. Une réponse de l’API confirme une étape de la demande. Les observations des processus mesurent un autre événement.

Dans [E1 historique](derived/rq2-e1.csv), 30 répétitions donnent 37,885735 s de médiane de t0 à la confirmation API, avec IC à 95 % de 37,191117 à 38,026518 s. La médiane des rapports individuels calculés depuis le marqueur vaut 90,259 %. La répétition 1 donne 101,938 %, avec un marqueur à −0,655533 s et une confirmation à +33,827747 s. La durée après écriture est encadrée de 33,013358 à 33,827747 s avec la lecture disponible. Le marqueur ne chiffre donc pas la part après persistance.

### Délai par profil en décembre

Médianes des bornes en secondes depuis la publication signée, 15 essais par ligne, reprises incluses. Les colonnes se recouvrent. Les [phases et différences individuelles](derived/p14-decomposition.csv) et les [événements](derived/p14-evidence.json) permettent de refaire chaque calcul.

| Profil | Lecture v2 | Persistance bornée | API confirmée | CRI confirmé | Sortie des instances initiales |
|---|---:|---:|---:|---:|---:|
| default | 3,935–3,948 | 4,172–4,478 | 38,244–38,259 | 37,988–38,037 | 34,127–34,385 |
| grace0 | 3,938–3,955 | 4,165–4,464 | 5,439–5,452 | 7,773–7,830 | 6,043–6,302 |
| sigterm | 3,897–3,906 | 4,171–4,466 | 5,933–5,953 | 5,539–5,598 | 4,014–4,272 |

Dans default, la première absence API est encore à 32,536–32,818 s de l’état borné. Dans grace0, l’intervalle correspondant va de −0,035 à +0,250 s et contient zéro. Dans sigterm il va de 0,389 à 0,718 s. La phase de lecture domine une plus grande partie du délai court. Les profils font varier la grâce et la réaction de PID 1 simultanément.

### Comparaisons grace0 moins sigterm dans chaque bloc

![Bornes et IC de quatre contrastes](figures/contrastes.svg)

| Critère depuis t0 | Médiane bornée en s | IC par blocs à 95 % en s | Signes certains | p ajusté de Holm |
|---|---:|---:|---:|---:|
| Première absence stable API | −0,271 à −0,235 | −0,742 à −0,207 | 14 négatifs sur 15 | 0,00391 |
| Confirmation API | −0,269 à −0,237 | −0,742 à −0,217 | 14 négatifs sur 15 | 0,00391 |
| Première absence stable CRI | +2,378 à +2,586 | +2,006 à +4,569 | 15 positifs sur 15 | 0,00049 |
| Confirmation CRI | +2,460 à +2,583 | +2,005 à +4,575 | 15 positifs sur 15 | 0,00049 |

Les bornes de mesure et les IC de rééchantillonnage répondent à deux questions différentes. L’inversion subsiste dans les 14 triplets sans reprise. Depuis le statut borné, la confirmation API présente 12 signes négatifs et trois indécidables. Le test conservateur donne p ajusté 0,0703 et 0,1147 sans reprise. Seuls cinq blocs autorisent une comparaison des fins Linux globales des trois profils. **Inversion étayée depuis t0 dans ces blocs, robustesse limitée depuis le statut.** Les [signes](derived/p14-sign.csv), [blocs](derived/p14-blocks.csv) et [contrastes asymétriques et sensibilités](checks/P14.md) détaillent le calcul. Les six ordres apparaissent une à quatre fois dans les essais disponibles. Le plan complet en prévoit cinq de chaque.

## RQ3 · Quelle application effective de la décision ?

Sur 38 789 événements exploitables, le contrôle relie 100 UID initiaux, 130 CID et 250 premières séquences confirmées. Après confirmation API, 26/45 essais courts ont une présence Linux certaine, dont neuf avec instance initiale seule, six avec les deux types et onze avec remplaçant seul. Après confirmation CRI, les 11/45 présences certaines appartiennent toutes à un remplaçant. La présence d’un processus peut inclure son sommeil. Sa dernière instruction CPU reste inconnue.

La fin des deux instances initiales est confirmée dans 45/45 essais, médiane 6,043–6,302 s. En tenant compte des remplaçants, 35/45 fins sont confirmées, médiane conditionnelle 8,526–8,792 s. Les dix censures concernent sigterm dans B02, B03, B05, B07, B08, B10, B11, B12, B13 et B15. B12 conserve une présence finale sur les trois vues. Les derniers relevés API comportent aussi une présence dans B02 et B03. L’analyse conserve B12 censuré. Un triplet ultérieur apportera une nouvelle observation.

Les cinq flux atteignent le délai historique dans 21/45 essais courts depuis leurs premières confirmations et dans 20/45 en exigeant une référence simultanément stable. La différence vient de B09 sigterm. Les suivis longs atteignent 60 s dans 4/5 cas selon les deux définitions. Les retours 04 et 05 sont conservés, soit 2/5, dont 1/4 parmi les suivis stricts.

| Chronologie en s depuis t0 | Confirmation API | Première présence du remplaçant | Sortie bornée du remplaçant | Couverture des cinq flux |
|---|---:|---:|---:|---:|
| p1-long-04 | 5,685–5,696 | 6,511–6,569 | 9,213–9,470 | 59,923182–59,976021 |
| p1-long-05 | 5,684–5,696 | 6,512–6,578 | 9,213–9,471 | 60,254123–60,327452 |

Les [chronologies](derived/chronologies.csv) donnent les bornes UTC et les identifiants d’événements des flux. Les [épisodes](derived/p14-episodes.csv) détaillent première et dernière présence, CID, UID, origine et sorties. Les [essais](derived/p14-trials.csv) conservent les deux définitions de couverture.

**Pour le réseau, aucune conclusion causale.** Le lab de décembre utilisait kindnet. La [qualification P2](checks/P2.md) exige deux pilotes Cilium sur un autre cluster, des réponses HTTP identifiées, quatre flux, une politique unique, cinq verdicts distincts attribuables et la restauration. Le lancement s’est arrêté avant installation. Un effet API, CRI ou Linux n’apporte aucune preuve de quarantaine réseau.

## RQ4 · Adaptive à coût comparable

| Budget par minute | Paires | GET Adaptive / Uniform | Écart agrégé | Paires manquantes |
|---|---:|---:|---:|---:|
| 120 | 15/30 | 2 160 / 2 158 | 0,0926 % | 15 |
| 180 | 13/30 | 2 790 / 2 801 | 0,3935 % | 17 |

La limite de 2 % s’applique au budget agrégé. Les 2,421 % de la paire 180-20 ont une valeur diagnostique. Pour 120-24 PeriodicUniform, la ligne 167 de `raw/main-p5v3-120-24-periodicuniform-0fe79227aa25/source/access.jsonl` dans la référence montre un GET de +72,001855524 à +72,002216167 s. Le relevé final commence à +72,006177440 s. Le compteur augmente de 143 pour 142 GET nominaux et 143 entre relevés. Le rapprochement passe de 55/56 à 56/56. La concordance rétrospective ne rétablit pas le critère nominal.

Les 672 changements sont détectés à 10 s. Les six IC API des effets appariés recouvrent zéro. Sept repères PUT UTC sont disjoints de l’intervalle API monotone de 1,465 à 47,112 ms. L’origine temporelle et la phase observée diffèrent. Les intervalles se recoupent après projection locale ou dans le même domaine UTC. La sensibilité au PUT modifie 140 des 336 classements d’objets, sans inversion certaine. Les IC en High aux deux budgets et Low à 180 excluent alors zéro. Ces mesures secondaires gardent leur propre définition.

Les paramètres τ Uniform/Adaptive valent 6/9 s puis 4/6 s. Aucun limiteur global partagé. Les dépassements stricts de τ en Low et la fenêtre de 72 s laissent le risque de famine ouvert. **Égalité opérationnelle des coûts et bénéfice indéterminés. Aucune équivalence démontrée.** Voir [fenêtres](derived/p5-windows.csv), [GET de bord](derived/p5-edges.csv), [sept écarts](derived/p5-disjoint.csv), [effets par classe et horizons](derived/p5-sensitivity.csv), [fraîcheur](derived/p5-freshness.csv) et [analyse détaillée](checks/P5.md).

## RQ5 · File, concurrence et ressources

![Médianes des 16 cellules](figures/convergence.svg)

Le plan comprend 6 000 occurrences de 80 digests distincts sur une couche BusyBox commune. Les 78 vagues avec résultat couvrent 2 940 occurrences. Il en reste 3 060. Sur 83 tentatives, cinq incidents kubelet à la taille 80 concernent quatre premières tentatives et une reprise supplémentaire. Deux incidents concernent p3-04-80-4. Les strates de sondage v1.0 et v1.1 restent séparées.

Sur 74 premières vagues exploitables, 39 ont un remplaçant Running. À la taille 80, 363/1 280 occurrences ont leur confirmation finale à 10 s, contre 941/1 280 pour la première séquence. Les 578 écarts s’expliquent par des présences API ultérieures. Les 320 inconnues des premières tentatives portent la proportion finale à 22,69–42,69 % sur 1 600. Les [taux à 5, 10, 30 et 60 s](derived/p3-horizons.csv) conservent les deux critères.

Quatre fins de lecture sont sous trois secondes après convergence, y compris en temps monotone. Leurs convergences initiales restent exploitables. Sur les 74 premières vagues valides, 70 passent le critère à la fin de la lecture Pods et 47 au début monotone de la lecture. La surveillance la plus tardive atteint +34,512 s avec reprises. **La convergence à 60 s et la stabilité pendant 60 s sont deux critères distincts.** Aucune fenêtre intégrale de 60 s n’est établie.

De 10 à 80 artefacts, la médiane des attentes moyennes en file passe de 0,115 à 2,500 s, le CPU du contrôleur de 0,385 à 4,515 s par vague et le pic résident médian de 38,8 à 44,0 Mio. À 80, les médianes de convergence à 1, 2, 4 et 8 réconciliations sont 30,09, 27,84, 23,48 et 23,46 s pour 4, 4, 3 et 5 premières vagues valides. La dernière cellule a un IC à 95 % de 23,38 à 24,63 s. Aucune comparaison adjacente n’atteint l’effectif prévu pour le test des signes. L’absence de 429 ne mesure pas l’attente dans le client.

**Effet descriptif de taille sur un hôte.** Le gain additionnel à huit réconciliations, l’équivalence et l’attribution d’un goulot à la file demeurent indéterminés. Les deux workers kind partagent l’hôte. Voir [vagues](derived/p3-attempts.csv), [cellules](derived/p3-cells.csv), [suivis insuffisants](derived/p3-short-follow.csv), [contrastes](derived/p3-paired.csv) et [sensibilités](checks/P3.md).

## Décision de reprise

Une campagne non qualifiée ne peut pas fournir les 275 observations attendues. Les [reçus de lancement kindnet](inventory/launch-kindnet.json) et [P2](inventory/launch-p2.json) documentent le blocage de capacité. Les premières unités, les marges, les scripts, les limites et l’état des ressources sont consignés dans [STATUS.md](STATUS.md). Le [contrôle de complétude](checks/completeness.json) demeure négatif.
