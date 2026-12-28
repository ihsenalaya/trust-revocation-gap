# TRG sur kind sous WSL2 — bilan du 28 décembre 2026

**184 résultats sur 420, soit 43,81 % du plan.** Cette reprise ajoute zéro mesure sur cluster. Les 236 unités restantes, les 39 contrôles et les 16 qualifications restent à exécuter. La capacité physique de C empêche la création des nœuds. Les quatre contrôles privés donnent le code 2 et interdisent la fermeture. Aucune ressource de campagne n’a été créée.

## Capacité et décision de départ

Le 28 décembre à 17 h 38 min 58 s UTC, la mesure Linux de C donne 1 475 276 800 octets disponibles, soit **1 406 Mio entiers**. La marge au-dessus de l’arrêt à 1 200 Mio est de 206 Mio. Les valeurs sont arrondies par défaut comme dans le lanceur. La mémoire disponible atteint 7 986 Mio pour un minimum de 2 000. Le système de fichiers de résultats dispose de 927 319 949 312 octets logiques et 65 736 881 inodes libres. Cette capacité virtuelle dépend de la croissance des VHDX sur C.

| Voie ou objectif | Minimum libre sur C | Déficit au relevé | Suite |
|---|---:|---:|---|
| kindnet | 4 096 Mio | 2 690 Mio | Refaire le contrôle de vacance et de capacité |
| P2 isolée | 12 288 Mio | 10 882 Mio | Après sauvegarde et retrait vérifié de kindnet |
| Marge recommandée | 20 480 Mio | 19 074 Mio | Objectif facultatif pour les deux voies successives |

Les seuils sont successifs. Le contrôle historique exige aussi plus de 1 450 Mio avant création. P2 redemande 8 192 Mio après la création des nœuds avant installation. La sauvegarde exige plus de 1 500 Mio en sus de la taille à copier. Les gardes du volume de résultats, de pression, de ressources et de mémoire restent actifs. Les tailles réelles des nouvelles traces, des images installées et de la sauvegarde ne sont pas encore mesurables. Le [relevé](export/capacity-final.json) et les [contrôles kindnet](checks/2.1-kindnet/check.json) sont datés séparément. Le contrôle P2 porte uniquement sur la [capacité](checks/2.1-p2/capacity-only.json) avant l’ouverture de cette voie.

Windows présente un seul disque de données utilisable, C. La petite partition sans lettre et les 6 Mio non alloués ne permettent aucune voie. L’inventaire [Windows](export/windows.json) dédoublonne les chemins observés dans le registre et sur disque. Les trois VHDX résident sur C, avec des longueurs de 117 376 548 864 octets pour Ubuntu, 40 209 743 872 pour les données Docker et 117 440 512 pour le système Docker. Une différence de taille entre le fichier Windows et l’espace occupé sous Linux ne garantit aucun gain récupérable.

Le moteur Docker local signale 51 images, 7,904 Go dont 6,026 Go récupérables *dans le moteur*, deux volumes actifs de 2,2 Go au total, deux conteneurs en cours et aucun cache de build. Les preuves TRG de décembre et la copie de consultation sur Windows réunissent environ 227 Mio. Les originaux sont conservés. Une purge ou une réduction de VHDX exigerait une décision distincte et ne garantit aucun gain physique précis. **Gain physique autorisé et certain identifié pendant cette reprise, 0 Mio.**

L’action la plus directe consiste à libérer de l’espace sur C hors des preuves et à mesurer le résultat. Viser 20 Gio permet de conserver de la marge. Une autre voie suppose un disque supplémentaire et l’autorisation d’y placer les VHDX concernés, avec un budget vérifié pour chaque volume et un avenant aux contrôles. Déplacer les CSV seuls laisserait les deux stockages principaux sur C. Aucune purge, migration, modification des seuils ni interruption des conteneurs existants n’a eu lieu.

## Identité et qualité de la reprise

La branche de référence `experiments/trg-kind-20261227` correspond au commit `5862ed52a6006419e8b965f59759e3e4362739ab`. Son parent de mesure est `3b4e2d18a7b9ae707c9622fcc2e1520b69b306c4`. Le code TRG de départ est `796b068f7323cc06455b6a17346aa0790b81ef3a`. Les 190 fichiers Git de la reprise, les 2 364 entrées du manifeste privé et les 133 entrées instrumentales 2.0 ont été vérifiés. Parmi ces dernières, 55 figurent aussi dans Git et 78 ont été retrouvées localement. Les fichiers de travail produits après livraison, notamment les rapports temporaires, sont distincts du manifeste. Voir [rapprochement](inventory/reconciliation.json) et [entrées](inventory/inputs-2.0.csv).

Aucune suite privée ou distante apportant une nouvelle unité vérifiée n’a été trouvée dans le périmètre inspecté. Les deux sorties 75 historiques précèdent toute création. Il n’existe ni cible reconnue à récupérer, ni journal de collecte de la reprise, ni tentative ouverte. La revue vide affiche zéro essai vérifié. Les quatre rapports de `complete.py` générés sous verrou sont identiques. Les filtres kindnet, P2 et global indiquent une couverture partielle. L’absence de paire ouverte signifie que les deux bras d’une paire absente restent tous deux à faire.

La version 2.0 est préservée. La copie de préparation **2.1-kind** corrige l’acceptation implicite d’un statut absent, ajoute le contrôle après rejeu et resserre les conditions de clôture. Un bras P5 exige notamment `complete`, `source_complete` et des preuves cohérentes. Une non-détection documentée reste censurée. La validité du recueil et la comparabilité des coûts sont contrôlées séparément. Les flux P3 sont évalués à partir du début monotone du dernier relevé. Les algorithmes et actions TRG restent ceux de la référence. Les tests hors ligne n’établissent pas l’effet de la nouvelle instrumentation sur le lab.

Le protocole 2.1 est gelé depuis 17 h 30 min 38 s UTC. Les 134 entrées et les 20 supports concordent. Les trois plans ont gardé leur identité et leur ordre, graine 20261227. Les [17 fichiers de différence](diff/changes.csv) et le [correctif](diff/changes.patch) couvrent le code, les contrôles et l’avenant. Les protocoles complets et leurs empreintes sont fournis séparément. Les versions 2.0 et 2.1 doivent rester distinctes.

## État par série

| Série | Résultats / prévus | À faire | Qualité des mesures disponibles | Conclusion scientifique |
|---|---:|---:|---|---|
| P1 longs | 5 / 10 | 5 | 4 suivis stricts sur cinq flux, deux retours | Fin d’exécution partiellement bornée |
| P2 réseau | 0 / 40 | 40 | Aucun pilote attribué ni événement Hubble sur cible neuve | Effet de la politique inconnu |
| P3 vagues | 78 / 160 | 82 | 74 valides au premier essai, 47 suivis stricts sur 74 | Tendance locale, causalité ouverte |
| P4 partagés P1 | 45 / 90 | 45 | 15 triplets, 35 fins Linux globales, 20 stabilités simultanées | Inversion API et CRI depuis t0 dans ces blocs |
| P5 bras | 56 / 120 | 64 | 28 paires, 55 bras concordants sur 72 s | Bénéfice à coût comparable indéterminé |

Les 190 tentatives principales comprennent 154 `ok`, 30 `failed` scientifiques et 6 `invalid`. Les résultats défavorables incluent 28 remplacements courts et deux longs. La liaison CID–PID de B03 et cinq incidents kubelet à 80, dont deux pour `p3-04-80-4`, restent documentés. Les invalides ont une trace, un journal et un code de session, sans reçu de résultat individuel. La version 1.0 compte 153 tentatives pour 147 résultats, la 1.1 en compte 37 pour 37. Les versions 2.0 et 2.1 n’en ajoutent aucune. Le [registre cumulatif](export/attempts-cumulative.csv) conserve les reprises et les preuves.

## Résultats par question

### RQ1 — Décalages des sources

Rekor fournit 944 rapprochements sur 1 000, médiane 18 s, IC 95 % de 16 à 20,5 s. Pour NVD moins OSV, 274 sur 300 donnent 1 056,1965 s, IC 95 % de 0,457 à 1 977,940 s. GHSA moins OSV donne 86 422 s sur 253 rapprochements, puis 11 304,562 s sur 155 après exclusion de 98 rapprochements de mai 2022. Les recherches sans résultat et l’erreur NVD restent dans les [900 états de recherche](history/timestamps.csv). Les [dates appariées](derived/rq1-pairs.csv) et les [observations Rekor](history/rekor.csv) montrent une forte sensibilité au filtre GHSA. Ces horloges externes n’entrent pas dans le calcul du délai commandé de TRG.

### RQ2 — Du signal à l’état et aux effets

Médianes bornées en secondes depuis t0, 15 essais par profil. Les [phases](derived/p14-decomposition.csv) se recouvrent. Les colonnes ne s’additionnent pas.

| Profil | Lecture v2 | Persistance bornée | API confirmée | CRI confirmé | Sortie des instances initiales |
|---|---:|---:|---:|---:|---:|
| default | 3,935–3,948 | 4,172–4,478 | 38,244–38,259 | 37,988–38,037 | 34,127–34,385 |
| grace0 | 3,938–3,955 | 4,165–4,464 | 5,439–5,452 | 7,773–7,830 | 6,043–6,302 |
| sigterm | 3,897–3,906 | 4,171–4,466 | 5,933–5,953 | 5,539–5,598 | 4,014–4,272 |

L’écriture de statut est attribuable par un PUT unique dans 1 essai sur 50. Les 49 autres conservent les bornes par lectures. Le marqueur interne est pris en début de réconciliation. Pour [E1](derived/rq2-e1.csv), sur 30 répétitions, la médiane de confirmation API est 37,885735 s et celle des ratios depuis le marqueur 90,259 %. La répétition 1 atteint 101,938 %. Ce ratio ne mesure pas la part après écriture du statut.

Dans 15 blocs, la médiane appariée de grace0 moins sigterm en confirmation depuis t0 vaut −0,269 à −0,237 s côté API et +2,460 à +2,583 s côté CRI. Les résultats ont respectivement 14 signes négatifs et 15 positifs. Le sens subsiste dans les 14 triplets sans reprise. Depuis l’état borné, l’API présente 12 signes négatifs et trois indécidables, avec p conservateur ajusté par Holm de 0,0703 et 0,1147 sans reprise. L’origine temporelle limite la portée du résultat. La grâce et la réaction de PID 1 changent ensemble. Les [tests et IC par blocs](derived/p14-sign.csv) distinguent incertitude statistique et bornes de mesure.

### RQ3 — Effet observé selon la couche

Sur les 45 essais courts, Linux montre une présence certaine après confirmation API dans 26 cas, dont 9 avec instance initiale seule, 6 avec les deux types et 11 avec remplacement seul. Après CRI, les 11 présences concernent des remplaçants. Une présence ne date pas la dernière instruction CPU. Les instances initiales ont une fin confirmée dans les 45 cas, la fin globale dans 35, et la stabilité simultanée stricte dans 20. Les dix fins globales non confirmées sont toutes sous sigterm. B12 reste censuré. Voir [épisodes](derived/p14-episodes.csv) et [chronologies](derived/chronologies.csv).

Les longs 04 et 05 montrent un retour. La couverture commune de 04 est 59,923182 à 59,976021 s, celle de 05 est 60,254123 à 60,327452 s. Seul 05 appartient aux quatre suivis stricts. Le contrôle de 04 et les dix triplets complets sont indépendants des mesures d’origine.

P2 reste sans verdict causal. Le [rendu Helm](checks/chart.json) de Cilium 1.20.6 comporte 21 objets. L’avenant contrôle explicitement le namespace supplémentaire `cilium-secrets`, son propriétaire Helm et ses UID. Aucune observation des trois agents ni de flux Hubble n’est disponible. Les pilotes 1 et 4 doivent établir le blocage attribué avec témoins et restauration, puis la transmission sans révocation. Les 15 quarantaines intra, 15 inter et 5 témoins de chaque placement restent à faire.

### RQ4 — Coût et délai de détection

À 120 appels/min, 15 paires donnent 2 160 GET nominaux pour Adaptive et 2 158 pour Uniform, écart agrégé 0,0926 %. À 180, les 13 paires donnent 2 790 et 2 801, écart 0,3935 %. Les 2,421 % de la paire 180-20 restent un diagnostic individuel. Le seuil de 2 % est agrégé. Les réglages τ Uniform/Adaptive sont 6/9 s et 4/6 s sans limiteur global partagé.

Les [deux fenêtres](derived/p5-windows.csv) donnent 9 909 GET sur 72 s pour 9 910 incréments et 9 910 GET entre relevés. Pour 120-24 Uniform, [ligne 167](derived/p5-edges.csv), le GET débute à +72,001855524 s et finit à +72,002216167 s avant le relevé à +72,006177440 s. D’où 142 GET nominaux, 143 entre relevés et 143 incréments. Ce rapprochement secondaire conserve le verdict nominal.

Les 672 changements ont été détectés à 10 s. Les six IC API appariés par classe et budget incluent zéro. Sept intervalles PUT UTC sont disjoints des lectures API monotones de 1,465 à 47,112 ms. L’origine et la phase observée diffèrent. La [sensibilité PUT](derived/p5-sensitivity.csv) modifie 140 des 336 classements sans inversion certaine. Les contrôles de [fraîcheur](derived/p5-freshness.csv) ne permettent pas d’écarter la famine à long terme. Les fenêtres, l’effectif incomplet et les réglages empêchent d’établir un bénéfice à coût comparable ou une équivalence.

### RQ5 — Concurrence et capacité du contrôleur

Les 78 vagues représentent 2 940 occurrences parmi 6 000, avec 80 digests et une couche BusyBox commune. Il reste 3 060 occurrences. Les deux workers partagent le même hôte. Sur les 74 premières vagues exploitables, 70 atteignent 3 s à la fin de la dernière liste Pods et 47 au début monotone. Les trois flux atteignent ensemble 47 sur 74. Les [quatre fins trop courtes](derived/p3-short-follow.csv) conservent leur convergence observée. La lecture la plus tardive atteint +34,512 s. Le seuil de convergence à 60 s ne démontre aucune stabilité continue de 60 s.

À 80 et 10 s, 941 premières séquences donnent 363 confirmations finales sur les mêmes 1 280 occurrences. Les 578 autres ont une nouvelle présence API. Les 320 inconnues initiales donnent une borne de 22,69 à 42,69 % sur 1 600. En sensibilité stricte sur les trois flux, 250 confirmations et 720 inconnues donnent 15,63 à 60,63 %. Voir [horizons](derived/p3-horizons.csv) et [vagues](derived/p3-attempts.csv).

À taille 80 et pour 1, 2, 4 et 8 réconciliations, les médianes de convergence atteignent 30,09, 27,84, 23,48 et 23,46 s sur 4, 4, 3 et 5 premières vagues valides. De 10 à 80, la médiane de l’attente moyenne en file passe de 0,115 à 2,500 s, le CPU du contrôleur de 0,385 à 4,515 secondes CPU et le pic résident médian de 38,8 à 44,0 Mio. Une attente client non instrumentée reste inconnue. Les [cellules](derived/p3-cells.csv) et les [comparaisons appariées](derived/p3-paired.csv) décrivent une tendance locale. L’écart 4 contre 8 ne démontre ni gain ni équivalence et la file ne suffit pas à identifier un goulot causal.

## Lacunes et reprise

Les [275 lignes](export/gaps.csv) relient chaque lacune à son origine, sa voie et sa commande. Les [16 qualifications](export/qualifications.csv) sont séparées. Kindnet attend 196 unités, dont 5 longs, 82 vagues, 45 courts et 64 bras P5. Les contrôles ajoutent un long, 30 courts, quatre vagues et quatre bras. Les 40 unités P2 ont leur propre ordre. Aucune donnée v4 ou v5 n’alimente ces cases.

La [recette détaillée](REJEU.md) distingue vérification du ZIP, rejeu privé, départ après libération d’espace et fermeture manuelle. L’[état](STATUS.md), la [validation](VALIDATION.md) et le [tableau des verdicts](checks/verdicts.csv) complètent ce rapport. L’analyse statistique utilise les blocs, vagues ou paires entières. Les mesures d’objets au sein d’une unité n’ajoutent aucune répétition indépendante. Aucune publication ou modification éditoriale n’a été effectuée.
