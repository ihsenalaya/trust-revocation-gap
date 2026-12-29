# TRG sur kind · Rapport de contrôle du 29 décembre 2026

**380 unités principales documentées sur 420.** Les 196 unités kindnet manquantes ont un résultat vérifié. Les 39 contrôles supplémentaires ont également un résultat. Le pilote de quarantaine P2 a été interrompu avant révocation. Il manque [les 40 unités réseau](export/missing.csv) et la qualification des deux pilotes. Une conclusion de quarantaine effective reste impossible.

Les 391 tentatives principales comprennent 314 résultats `ok`, 66 résultats scientifiques `failed` et 11 incidents `invalid`. La référence en apporte 190, dont 154, 30 et 6 respectivement. La reprise en ajoute 201, dont 160, 36 et 5. Les 66 résultats défavorables restent dans les 380. Les incidents et les [liens de reprise](export/attempts.csv) restent visibles. Le cumul sert au suivi de l’exécution. Les unités statistiques sont les blocs, les vagues et les paires.

| Série | Historique + nouveaux | Couverture | Qualité | Conclusion |
|---|---:|---:|---|---|
| P1 longs | 5 + 5 | 10/10 | 9 horizons stricts de 60 s. Une répétition indépendante de 04 en plus | Des remplacements surviennent aussi en suivi long |
| P2 réseau | 0 + 0 | 0/40 | Un pilote invalide, aucun POST v2 de ce pilote | Indéterminé |
| P3 vagues | 78 + 82 | 160/160 | 156 premières tentatives exploitables. 4 lignes historiques récupérées après 5 incidents | Délais liés à la charge sur cet hôte |
| P4 courts, partagés avec P1 | 45 + 45 | 90/90 | 30 triplets dont 28 sans reprise. Fin Linux globale confirmée dans 78/90 | Classement API et CRI inversé depuis t₀ |
| P5 bras | 56 + 64 | 120/120 | 30 paires à chaque budget. 119/120 compteurs nominaux rapprochés | Coût nominal comparable seulement à 180. Compromis de latence par classe |

Hors plan, les 39 observations comprennent 1 long, 30 courts, 4 vagues et 4 bras. Leurs 16 résultats `ok` et 23 `failed` ne changent aucune ligne antérieure. Les 10 pilotes et 4 calibrations kindnet sont rejoués à part. [Couverture](export/coverage.csv) · [Contrôles et liens historiques](export/supplementary.csv) · [Qualifications](export/qualifications.csv) · [État sous verrou](checks/complete.json)

## RQ1 · Variation entre sources

Les [900 recherches sur 300 CVE](reference/history/timestamps.csv) comprennent 25 absences OSV, 23 GHSA, une absence et une erreur NVD. Les 63 comparaisons du manifeste historique concordent. Les 370 observations v4 et 90 v5 restent distinctes de la campagne kind.

| Différence | Observations | Médiane en s | IC 95 % en s |
|---|---:|---:|---:|
| Rekor, intégration moins début de validité | 944/1 000 | 18 | 16 à 20,5 |
| NVD moins OSV | 274/300 | 1 056,1965 | 0,457 à 1 977,94 |
| GHSA moins OSV | 253/300 | 86 422 | 66 673 à 88 228 |
| GHSA moins OSV, mai 2022 exclu | 155/253 | 11 304,562 | 9 344,613 à 24 924,618 |

**Verdict.** Le filtre temporel change fortement l’estimation. Les 98 références GHSA de mai 2022 ont une médiane de 97 937 596,942 s. Deux écarts négatifs persistent hors mai. Pour Rekor, 56 débuts de validité manquent. Ces comparaisons entre sources ne s’ajoutent pas au chronomètre TRG. [Paires et filtre](historique/rq1-pairs.csv) · [Rekor](reference/history/rekor.csv) · [Incertitudes](historique/historical.json)

## RQ2 · De la publication à l’observation

La transition interne est datée au début de la réconciliation. Pour E1 historique, la médiane de t₀ à la confirmation API est 37,885735 s sur 30 répétitions. La médiane des ratios depuis le marqueur vaut 90,259 %. La ligne 1 atteint 101,94 %. Ce rapport ne mesure pas la part après persistance. Le contrôleur demande zéro réplique avant les évictions. Les phases peuvent se chevaucher.

Sur les 45 nouveaux essais courts, les médianes de t₀ à l’état borné sont comprises entre 3,122 et 3,425 s selon le profil. Pour la confirmation API, les bornes valent 37,406 à 37,420 s pour default, 4,717 à 4,732 s pour grace0 et 4,974 à 4,986 s pour sigterm. Les délais de grâce et les commandes de PID 1 changent ensemble. Voir la [décomposition par profil](synthese/p14/RQ23.md), les [chronologies](synthese/p14/chronologies.csv) et les [écritures et conflits](synthese/p14-put/RQ23-put.md).

**Verdict.** Les durées et leur répartition varient selon le profil. Sur 81 observations de reprise P1/P4 hors pilotes, 11 écritures permettent de resserrer directement l’intervalle d’état, dont 4/45 dans P4 principal. Les 70 autres conservent les bornes GET. La présence d’une réponse HTTP 200 ne suffit pas à isoler la première écriture. Les 33 conflits et leurs reprises sont documentés. Les deux exports utilisent des pseudonymes différents pour les UID et les réconciliations. Le contrôle public indépendant s’appuie sur l’essai et les versions de ressource.

## RQ3 · Ce que chaque observateur permet d’établir

Sur les 90 essais courts, une présence Linux certaine après confirmation API apparaît dans 53 cas (26 + 27), après confirmation CRI dans 23 (11 + 12), tous avec remplaçant dans ce dernier groupe. La présence d’un processus ne date pas sa dernière instruction. Les fins globales historiques 35/45 et les stabilités simultanées 20/45 mesurent des critères distincts. Dans la reprise, 43/45 fins globales sont confirmées. B20 et B22 sigterm restent censurés. B19 et B20 sont détaillés avec leurs événements dans les [chronologies vérifiables](synthese/p14/RQ23.md) et les [séquences](synthese/p14/sequences.csv).

Le long 04 historique couvre 59,923182 à 59,976021 s. Les longs 04 et 05 montrent un remplacement, comme 3/5 des nouveaux longs. Le complément indépendant de 04 couvre son horizon et montre un remplacement. Les dix triplets ciblés prolongés ont 30 fins globales confirmées, dont 22 observations avec remplacement. Les dix fins manquantes historiques, dont B12, restent inconnues. Les deux incidents B05 ciblés montrent un troisième UID avant l’échec de lecture Linux. Leur exclusion technique peut sélectionner la durée des processus observables.

**P4.** Depuis la publication, la différence grace0 − sigterm sur 30 blocs est négative pour 29 confirmations API et positive pour les 30 confirmations CRI. Les bornes des médianes valent −0,271 à −0,240 s et +2,193 à +2,315 s. Les IC à 95 % par bloc sont respectivement −0,494 à −0,231 s et +1,964 à +4,309 s. Les six ordres apparaissent cinq fois chacun. Depuis les GET d’état, l’API conserve 19 signes négatifs et 11 indécidables (Holm 0,401). Avec les PUT liés, le p ajusté vaut 0,1975. L’inversion est étayée depuis t₀. Sa robustesse statistique dépend de l’origine. [Toutes les comparaisons](synthese/p14/signes.csv)

![Différences P4](figures/p4.svg)

**P2.** Sur le second cluster sans CNI par défaut, le [rendu vérifié](checks/chart.json) et l’[installation](checks/p2-installation.json) établissent Helm 3.18.6, Cilium 1.20.6, trois agents et Hubble 1.20.6. Dans le [pilote 01](checks/p2-invalid.json), 16 sondes de santé de la cible et 14 du témoin ont réussi. Aucune ligne client n’est archivée. La variation de l’écart UTC moins temps monotone atteint 49,619590 ms, au-delà de 5 ms, avant l’émission de la révocation. L’unique capture Cilium ne contient aucun flux attribuable. Aucun blocage réseau, aucune transmission témoin et aucune restauration ne sont qualifiés. [Fenêtres indépendantes](checks/horloges.csv)

## RQ4 · Coût et délai des consultations

Sur les 60 paires, 1 440/1 440 changements sont détectés à 10 s. À 120, les 4 318 GET nominaux Uniform et 4 320 Adaptive donnent un écart agrégé de 0,0463 %. Le bras historique 120-24 Uniform manque cependant le critère individuel de rapprochement. Le GET de la ligne 167 commence à +72,001855524 s après la fenêtre et finit avant le relevé à +72,006177440 s. D’où 142 GET nominaux pour 143 incréments. L’historique conserve 9 909 contre 9 910 et 9 910 entre relevés. À 180, les 6 470 et 6 458 GET donnent 0,1856 % et 60/60 concordances.

Les diagnostics indépendants montrent à 120-24 un défaut cette fois chez Adaptive (143 contre 144, accord entre relevés), à 180-20 un écart individuel de 2,410 % après 2,421 % historiquement. Le seuil de 2 % s’applique au budget agrégé. Les sept intervalles PUT UTC et API monotones historiques disjoints sont maintenus séparés. Aucune disjonction sur les 768 événements principaux nouveaux et les 48 de contrôle. Le critère PUT UTC modifie 293/720 classements sans inversion certaine.

**Verdict.** À 180 uniquement, le critère de coût est rempli. Pour High, la moyenne appariée Adaptive − Uniform est bornée entre −0,936 et −0,405 s (IC descriptif −1,133 à −0,206). Pour Low, elle vaut +0,505 à +1,035 s (IC +0,168 à +1,363). En Medium l’IC inclut zéro, sans démonstration d’équivalence. Les réglages τ sont 6/9 s à 120 et 4/6 s à 180, sans limiteur global partagé. Le contraste mesure les configurations complètes. Les 2 636 intervalles Adaptive Low dépassent τ. Aucun intervalle observé ne dépasse 20 s, mais les fenêtres de 72 s ne garantissent pas l’absence de famine. [Analyse par classe](synthese/p5/RQ4.md) · [Sensibilité PUT](synthese/p5-put/RQ4-put.md)

![Latences P5](figures/p5.svg)

## RQ5 · Charge, concurrence et ressources

Les 82 nouvelles vagues couvrent 3 060 occurrences. Les 6 000 occurrences prévues utilisent 80 manifestes à couche BusyBox commune. Les deux nœuds de travail partagent un hôte. Les 5 incidents kubelet historiques à 80, dont deux pour p3-04-80-4, laissent 320 occurrences inconnues à la première tentative. Quatre vagues ont une reprise valide. La modification du délai kubelet et les versions de collecte restent séparées.

Sur 156 premières vagues exploitables, 2 935/5 680 confirmations finales à 10 s donnent des bornes de 48,9 à 54,2 % sur 6 000. À 80, on passe de 941 premières séquences confirmées à 363 finales sur 1 280 en décembre. Le cumul passe de 2 167 à 792 sur 2 880. Une présence ultérieure ou une rupture interrompt la première séquence. Avec les 320 inconnues, la proportion finale à 10 s est comprise entre 24,75 et 34,75 % sur 3 200. [Horizons et inconnues](synthese/p3-temps/horizons.csv)

Le suivi des trois flux à 3 s atteint 47/74 historiquement et 82/82 dans la reprise. En décembre, 70/74 passent le critère utilisant la fin de la lecture Pods. Les quatre compléments passent les contrôles stricts et restent séparés. Les 60 s désignent une échéance de convergence. Une stabilité continue pendant 60 s n’a pas été mesurée.

**Verdict.** À 80, le passage de 1 à 8 réconciliations donne −5,87 s en médiane sur 9 paires comparables (IC −7,47 à −4,41). Sur la reprise seule, la médiane des attentes moyennes en file passe de 5,31 à 2,01 s et le CPU de 3,46 à 4,44 s par vague. Dans les comparaisons adjacentes, seul le passage de 2 à 4 à 40 artefacts franchit le seuil après correction sur 15 tests par taille (−1,09 s, 10 paires, p ajusté 0,02930). La famille de tests est un choix analytique explicité. Une association avec la file ne prouve pas sa responsabilité causale. Une attente client non instrumentée reste inconnue. [Vagues et coûts](synthese/p3/RQ5.md) · [Contrastes adjacents](synthese/p3-adjacent/RQ5-adjacent.md)

![Convergence P3](figures/p3.svg)

[État de la cible](STATUS.md) · [Contrôles et limites](VALIDATION.md) · [Rejeu et reprise](REJEU.md)
