# Avenant AKS · reconstruction des allocations

## Portée

Cette matrice attribue 898 positions à un banc Azure distinct. Elle ne contient aucune observation de terrain. Le gel des sources du plan précède celui de l’inventaire réel, des images exécutables et des contrôles d’admission. L’accès aux sources ne prouve ni la présence ni l’équivalence d’un opérateur sur la cible. Une cellule non admise reste à l’état `NOT_RUN`.

La filiation repose sur deux révisions de [trust-revocation-gap](https://github.com/ihsenalaya/trust-revocation-gap).

| Révision | Rôle |
|---|---|
| `76c01618f5ec49505b9accba4ce3d8e60745bc19` | [Couverture 2.5](https://github.com/ihsenalaya/trust-revocation-gap/blob/76c01618f5ec49505b9accba4ce3d8e60745bc19/experiments/trg-kind-watch-25-20261229/lecture/bilan/coverage.csv), paramètres de décembre, qualifications et contrôles de 2.2, attribution et continuité des observations P2 |
| `19d3b7bb60a951c29bf20e89963715da3588b602` | [Contre-audit](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-contre-audit-20261229/lecture/PLAN.md), [3.1](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ebpf-enforcement/lecture/plans/PROTOCOL.md) et [Blue-Green](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ingressnightmare-blue-green/PROTOCOL.md) |

Les 26 fichiers, leurs identifiants d’objet Git et leurs SHA-256 sont épinglés dans `build.py`. Chaque lecture vérifie les octets intacts, y compris les fins de ligne. Les fichiers de protocole suffixés `.yaml` contiennent du JSON. Le programme lit les anciens scripts comme texte et reproduit séparément le tirage P5. Il compare le tirage aux soixante paires enregistrées.

## Contrôle reproductible sur Azure

Depuis le conteneur de contrôle Azure autorisé, avec Python ≥ 3.10, la bibliothèque standard, des certificats racines valides et les quatre sources du plan dans `/opt/trg/plans`, lancer une seule fois la commande suivante.

```sh
sh /opt/trg/plans/run_checks.sh
```

Le contrôle lit uniquement les fichiers publics gelés via HTTPS sur `raw.githubusercontent.com`, sans jeton, branche flottante ni redirection. Il n’écrit aucun résultat d’expérience. Il exige deux répertoires neufs et expose les contrôles de génération dans la sortie standard. En cas d’arrêt, conserver l’erreur et écarter les sorties partielles. Aucun fichier ne doit être considéré complet avant le message `PLAN_OK` et la vérification des empreintes.

Pour un audit isolé sur Azure, les étapes unitaires suivantes demandent une nouvelle destination pour chaque écriture. Si les imports officiels sont déjà disponibles sous `IMPORT/<SHA>/experiments/…`, omettre l’import réseau.

```sh
python3 -I -B -S build.py --sources
TRG_PLAN_IMPORT_AZURE=1 python3 -I -B -S import_sources.py IMPORT
python3 -I -B -S test_plan.py IMPORT
python3 -I -B -S build.py IMPORT DEST
```

L’option `--sources` renvoie un triplet par ligne, séparé par des tabulations, avec révision, chemin du dépôt et objet Git. Le marqueur d’environnement de l’importeur sert uniquement à prévenir les départs accidentels. Le gestionnaire de campagne vérifie l’identité Azure indépendamment.

## Comment lire les sorties

- `plan.jsonl` contient une ligne par position. `ordre`, `tranche` et `rang` commencent à 1. `id` est unique dans cette matrice. L’identité d’une tentative comprend en plus le nouvel identifiant de campagne et une identité d’exécution neuve. Conserver l’ordre pour chaque sous-plan. Le dernier champ d’état initial ne préjuge jamais du verdict.
- `source` renvoie à la clé de `sources.csv`. `position_source` désigne la ligne logique hors en-tête pour les CSV, la position du pilote, celle du couple scénario/bras avant répétition ou celle du traitement pour les listes du protocole 3.1. `lineage.csv` conserve le SHA-256 du contrat, le rattachement et l’empreinte canonique du stimulus. Les références aux tentatives de décembre indiquent uniquement la filiation.
- `version_source` désigne le contrat de mesure. `version` désigne le traitement à préparer. Le suffixe historique indique la strate du protocole d’origine, même lorsque celui-ci contenait le mot kind. La cible à provisionner reste uniquement AKS. La comparaison impose d’épingler avant admission le code et son image par traitement. Une compatibilité supposée ne suffit pas.
- `stimulus` reprend la ligne mère. `execution` précise les réglages effectifs, en particulier les fenêtres pilotes. `contracts.json` rassemble les paramètres communs. Les paramètres des séries historiques en minuscules diffèrent des séries 3.1 en majuscules. Les plans et seuils d’origine continuent de s’appliquer dans leur strate hors adaptations d’environnement explicites.
- `pairs.csv` matérialise les 68 comparaisons entre versions, 81 couples panne/témoin et 10 couples R/E. Les autres blocs, notamment stratégies P5, triplets A/B/C et profils P4, sont définis par leurs stimuli et `bloc`. `budget.csv` contient des hypothèses en secondes. `SHA256SUMS` couvre les sept pièces générées.
- `coverage.csv` est un état initial immuable par version, famille, série et version source. La progression se recalcule séparément sur le journal et les preuves. Une position compte une fois, même après incident technique. `restant = prevu − tente`, `recevable = favorable + defavorable + censure`, `inconclusif = tente − recevable` et `non_resolu = prevu − recevable`. Une censure recevable exige au moins une borne vérifiée. Aucune conclusion favorable en l’absence de preuve. Distinguer une première tentative interrompue de la dernière tentative recevable. Un fait défavorable observé reste consigné y compris si d’autres mesures manquent.

## Dénominateurs

| Famille | Positions | Interprétation |
|---|---:|---|
| qualification | 16 | 7 pilotes initiaux, 3 paliers P3, 4 calibrations P5, pilotes P2 01 et 04 |
| historique_31 | 420 | Paramètres originaux sur le traitement 3.1 multi-artefacts |
| apparie_historique | 68 | Témoins AKS avec la version historique de l’unité liée |
| controle_origine | 39 | 30 P4, 1 P1, 4 P3, 4 P5 sous contrat 2.2 |
| pilote_31 | 6 | Une quarantaine et une éviction par bras |
| principal_31 | 144 | 24 triplets P2 et 24 triplets P1/P4 |
| panne_31, temoin_panne_31 | 81 + 81 | 27 combinaisons répétées trois fois, chacune avec témoin neuf |
| charge | 9 | Trois blocs de trois configurations |
| bg_pilot, bg_nominal, bg_cold, bg_control | 2 + 20 + 2 + 10 | Quatre strates distinctes et dix paires nominales |

### Héritage expérimental

Les 380 entrées du protocole 1.0 sont identiques à celles du 1.1. Les 196 restantes après les 184 premières sont identiques au reliquat 2.2. Les 40 P2 suivent l’ordre des essais du plan 2.5. Le raccordement au bilan distingue les strates 1.0 (147), 1.1 (37), 2.2 (196) et 2.5 (40). Un changement de version en milieu de bloc doit rester visible. Les 420 identifiants sont réutilisés comme identifiants de scénario et leur ordre relatif est conservé. Aucune issue antérieure n’est transposée.

Les deux pilotes P5 et le pilote P3 proviennent du préfixe 2.1. Les quatre autres pilotes initiaux, trois paliers et quatre calibrations ont le contrat 2.2. Les deux positions P2 encore non exécutées dans la table 2.2 sont rapprochées des pilotes 2.5, validés avant leur série. Chaque pilote P2 et la position principale de même numéro restent distincts. La tentative technique supplémentaire du P2 initial ne crée aucune cellule. Les 39 contrôles gardent leur lien et leur justification, sans écrasement des originaux. Les essais prospectifs envisagés au contre-audit ne sont pas assimilés à des observations ou à des cellules supplémentaires.

- P1/P4 partagent les 90 positions courtes en 30 triplets, avec cinq répétitions de chaque permutation. Dix positions P1 longues s’ajoutent. Conserver les commandes, les délais de grâce, la mesure par flux, les ruptures et les remplaçants. Distinguer l’absence initiale et la stabilisation réellement couverte. Appliquer le prolongement de suivi uniquement dans les versions qui le prévoient.
- P2 comporte trente quarantaines et dix témoins. Distinguer les quatre flux HTTP des huit flux TCP de 3.1. Exiger les huit suivis continus, cinq rejets consécutifs distincts attribués ou cinq transmissions appariées, des témoins stables et la récupération documentée. La liaison indirecte exige deux observations adjacentes compatibles, la marge de 5 ms, une enveloppe extérieure d’au plus 20 s et l’unicité prouvée du propriétaire. La disponibilité du CNI et de sa télémétrie sur AKS doit être démontrée. Le drapeau de blocage historique des premières versions demeure dans leurs sources intactes.
- P3 croise dix blocs, les tailles 10, 20, 40 et 80 et les concurrences 1, 2, 4 et 8. À 80, les délais de lecture des statistiques et du coupe-circuit passent de 8/11 s à 20/23 s à partir de la version 1.1. L’horizon de décision n’est pas une preuve de surveillance continue jusqu’à cet horizon. Mesurer aussi file, coûts et couverture des flux.
- P5 conserve douze artefacts par bras, quatre par classe, deux budgets de 120 et 180 appels/minute et trente paires par budget. Après disponibilité des Pods et vérification TRUSTED des douze objets, attendre le décalage global prévu pour la paire, contrôler à nouveau les identités et les GET puis prendre l’origine à la fin du premier relevé de métriques. Les événements du plan principal sont répartis entre 10 s incluses et 28 s exclues sur 72 s. Le pilote comprime ses événements entre 3 et 13 s sur 30 s. La calibration dure 72 s sans révocation. Évaluer le coût avec les deux comptages et le critère de 2 % relatif à la moyenne au niveau du budget complet. Ne pas introduire de limiteur de lecture de la source.

### Comparaison interversion sur le même AKS

La sélection est déterministe, fondée sur le plan, jamais sur une issue. Le bloc est retenu au complet. Chaque cellule historique est immédiatement adjacente à son homologue 3.1 dans une même tranche. Les deux réalisations utilisent le même stimulus, le même ordre de digests et de couches et les mêmes rôles des nœuds. Chaque réalisation reçoit de nouveaux UID, clefs de test et répertoires. L’identité de la version doit être vérifiée après chaque changement. Aucune charge simultanée sur la cible.

| Série | Blocs historique puis 3.1 | Blocs 3.1 puis historique | Témoins | Couverture recherchée |
|---|---|---|---:|---|
| P1 | 1 | 10 | 2 | Deux sens pour les longues |
| P4 | 1, 13, 23 | 2, 19, 30 | 18 | Chacune des six permutations du triplet |
| P2 | 1 | 2 | 8 | Un témoin intra et un inter, six quarantaines |
| P3 | 1 | 10 | 32 | Deux blocs complets donnant les deux sens dans chacune des 16 cellules |
| P5 | 1, 26 | 29, 30 | 8 | Les deux ordres des stratégies aux deux budgets |

Avec ces contraintes de couverture et d’inversion, chaque ligne du tableau utilise le plus petit nombre de blocs correspondant. Il y a 34 paires de chaque sens au total. Une portion de bloc P3 peut être interrompue par une autre série conformément à l’ordre historique. La comparaison porte sur les blocs complets, même s’ils requièrent plusieurs tranches de trois positions au maximum. Cette sélection identifie des écarts sur les cellules observées. Elle ne permet pas de généraliser à toutes les versions, charges et distributions d’ordres. En particulier, le choix des blocs extrêmes P3 associe version d’instrument et période à l’ordre du contraste. Présenter les différences appariées, les cellules absentes et la couverture par strate. Les deux blocs P3 ne fournissent aucune garantie de précision. Les 39 contrôles indépendants ne complètent jamais ces couples.

### Campagne 3.1

Conserver la graine 310129 et les 144 identifiants dans l’ordre exact du parent. Les six pilotes restent séparés. Contrôler chaque bras sur les deux nœuds, émettre et vérifier une anomalie intentionnelle, une activité autorisée, le témoin et une récupération sous décision fraîche. Les contrôles de capacité et de liaison des instruments sont des préalables d’admission, distincts des répétitions. Si une configuration manque, suspendre la comparaison complète.

Les quatre strates de chaque série croisent placement et nœud initial. Chaque strate contient les six ordres des trois bras. A conserve le mécanisme historique instrumenté, B modifie la réconciliation, l’admission et la politique, C ajoute l’application locale et sa préparation. Le contraste principal C moins B porte sur l’ensemble de ces ajouts. Décrire séparément C moins A et B moins A.

- P2 utilise quatre couples orientés entre pairs, chacun sur connexion TCP neuve et persistante ouverte avant retrait. Le témoin demeure sur le nœud de la cible. Période 250 ms, tolérance 50 ms, expiration 180 ms, cinq succès initiaux, fenêtre de 80 s avec demande à +10 s et au moins 60 s après décision. Une session persistante perdue conserve son identité. Observer T0 à la décision avant publication, T1 à réception et T2 à activation vérifiée lorsque disponibles. Séparer perte T3, refus explicite, début rétroactif T4 et confirmation après au moins cinq refus et une seconde. L’objectif C d’une seconde concerne le début commun aux quatre flux cible, avec comparaison littérale au temps de confirmation publiée séparément. Préserver toute fuite et toute reprise. Sans T2, ne pas conclure sur l’application au noyau. Distinguer les réponses tardives et vérifier la récupération en quinze secondes.
- P1/P4 emploie une éviction puis une demande de remplacement à +2 s, même artefact, nœud choisi, requête d’admission prouvée et témoin autorisé. Suivre les cinq flux à 250 ms avec écart maximal 750 ms, stabilité 1 s, suivi après confirmation commune de 120 s et plafond de 180 s. Réarmer après présence ou rupture et censurer à la dernière borne prouvée.
- Les huit pannes communes sont planifiées pour chaque bras et les trois incidents propres à l’agent uniquement pour C. Réaliser trois couples indépendants par combinaison, en inversant l’ordre panne/témoin à chaque répétition. Figer les adaptateurs autorisés et vérifier qu’ils atteignent effectivement le composant visé. Si la panne ne s’applique pas au bras ou que l’injection est impossible, conserver la position et la raison de non-admission. Les tests de transition doivent conserver un repère de demande même si aucune décision n’aboutit. Ne jamais fabriquer T0. Documenter les deux 503, le cas 429 puis 409 et les maintiens de 30 s lorsqu’ils s’appliquent. Une perte de l’agent impose une lecture indépendante.
- Les trois blocs de coût sont exploratoires. Chacun fixe douze artefacts, quatre requêtes ouvertes par seconde et par artefact, moitié neuves et moitié persistantes en alternance, pendant 120 s. Même charge applicative signée, sans relance, à l’état autorisé. L’ordre application instrumentée, observation supplémentaire, système complet est constant et reste sensible à l’échauffement. Le budget 120 concerne le contrôleur complet. Les requêtes applicatives sont indépendantes de ce budget. Comparer les coûts en secondes CPU cumulées à travail identique, la mémoire, les erreurs, les requêtes API et les délais par classe. Une base nulle rend le contraste relatif indéterminé. Toute perte de couverture est rapportée avant le seuil de 10 %.

Présenter médianes de différences par blocs et intervalles percentiles à 95 % par 5 000 rééchantillonnages de blocs entiers. Conserver les strates manquantes et l’analyse des premières tentatives. Aucun rééchantillonnage de paquets, extension selon les résultats ou interprétation des extrêmes comme garanties.

### Blue-Green

Maintenir les 34 positions du parent, graine 311974. Garder les deux pilotes, cinq paires R/E dans chaque sens à chaud, deux démarrages à froid et les dix contrôles séparés. Les contrôles locaux antérieurs ne sont pas inclus. Seule une cible privée jetable isolée, sans accès externe ni données ou identifiants réels pour les applications, peut être admise. Une seule couleur doit d’abord être vérifiée à la fois sur le même banc. Toute manipulation de sécurité reste limitée à des stimuli bénins de qualification.

Mesurer les requêtes HTTPS prévues, émises, servies et acquittées, la couleur de destination, le flux long, les erreurs de témoin et la continuité. Conserver au moins 30 s avant T0 et 60 s après isolement ou borne de la référence. Poursuivre la charge si la fenêtre de 110 s ne suffit pas. Distinguer blocage sélectif par UID et par chemin, isolement complet et arrêt Linux. En référence R, conserver la lecture directe de Blue jusqu’à +15 s et clôturer les effets à +19 s avant retrait technique. En E, conserver la limite de protection de 3 s, la préparation à 8 s, le drainage maximal de 12 s, l’expiration absolue à 15 s et le contrôle de non-recréation à 30 s. La preuve individualisée reste obligatoire pour toute attribution au noyau. Une erreur volontaire détectée conserve son verdict d’indisponibilité. Une perte de preuve empêche un succès.

## Capacité, horloges et conservation

L’avenant transpose uniquement l’environnement. Aucun nom, UID, volume, contexte, quota de poste ou identité de campagne antérieure n’autorise la collecte AKS. Avant collecte, geler un reçu d’inventaire neuf avec l’identité de campagne, le cluster et son UID, les deux nœuds de charge et leurs rôles, versions Kubernetes, Linux, CRI, CNI et observabilité, inventaire de digests par plateforme, identités des contrôleurs et observateurs, configurations, droits, quotas, espaces des preuves et points d’arrêt financiers. Une empreinte de scénario n’est pas une preuve de conformité de l’exécutable. Si une image doit être reconstruite, enregistrer les deux empreintes et refuser le contraste à digests identiques lorsqu’il n’est plus possible.

Réserver les ressources nécessaires à la tranche et au retour sûr. Pour 80 éléments, vérifier les objets allouables et la marge sur chaque nœud, en tenant compte des DaemonSets, de l’observation, du cache, des limites de débit et des volumes hors données. Les paramètres historiques P3 incluent des demandes de 5 mCPU et 4 Mio et des limites de 100 mCPU et 32 Mio par cible. À 40 cibles par nœud, ils représentent 200 mCPU et 160 Mio demandés et 4 CPU et 1 280 Mio de limites, auxquels s’ajoutent les autres processus. Les seuls quotas théoriques ne suffisent pas. Contrôler les paliers 10/20/40/80, les sondes et la complétude effective des listes, watches, journaux et mesures. Vérifier l’absence de pression Ready, CPU, PID, mémoire ou disque, la disponibilité des capacités et des chemins de sauvegarde indépendants. Les séries sans capacité ou instrumentation équivalente restent suspendues.

Pour chaque domaine, encadrer l’UTC entre deux relevés monotones en ns entières. Prévoir 481 relevés à 250 ms sur au moins 120 s et une amplitude maximale de 5 000 000 ns entre le maximum de UTC moins avant et le minimum de UTC moins après. Conserver le suivi pendant l’essai. Distinguer la dérive du décalage entre horloges. Toute attribution entre domaines exige aussi une borne de décalage relatif prouvée au plus égale à 5 ms, avec incertitude propagée aux comparaisons. Ne pas comparer des temps monotones de domaines différents.

Une unité active au maximum, verrou exclusif et journal append-only scellé avant et après tentative. Tranche de trois unités au plus, relecture de chaque pièce, double sauvegarde indépendante et comparaison des empreintes. En cas d’identité, de préfixe, d’horloge, de preuve ou de réserve incohérente, suspendre et conserver l’incident. Une tentative supplémentaire ne crée pas une position et exige un incident technique admissible documenté, une identité fraîche et un lien de reprise. Aucune répétition après résultat défavorable ou censure. Les épreuves de comparaison Kyverno, si prévues, ont leur propre matrice.

## Devis temporel hors crédits d’infrastructure

Les durées suivantes sont des hypothèses de capacité pour un parcours sériel. Elles ne remplacent aucun délai de suivi, de retrait ou d’arrêt de sécurité.

| Série | Positions | Préparation par unité (s) | Fenêtre provisionnée (s) | Vérification (s) |
|---|---:|---:|---:|---:|
| P1 long hérité | 14 | 25 | 180 | 15 |
| P2 hérité | 50 | 35 | 110 | 18 |
| P3 | 200 | 60 | 73 | 28 |
| P4 partagé | 141 | 25 | 121 | 15 |
| P5 | 138 | 45 | 78, sauf 30 pour les deux pilotes | 20 |
| P2 3.1 avec pilotes | 75 | 35 | 95 | 20 |
| P1/P4 3.1 avec pilotes | 75 | 35 | 180 | 20 |
| Pannes et témoins | 162 | 35 | 110 | 20 |
| Charge | 9 | 45 | 120 | 20 |
| Blue-Green | 34 | 60 | 140 | 30 |

Les unités représentent 150 859 s. Les 352 tranches ajoutent 120 s de préqualification et une provision de 40 s de contrôle et double copie chacune, soit 56 320 s. Réserver aussi trois heures pour l’installation des contrôles et les gardes transverses et une heure pour la clôture. L’ensemble atteint 221 579 s, environ 61,55 h. Une marge de 20 % porte la provision à 73,86 h, hors délais de création et de retrait de l’infrastructure, récupération d’incident et campagnes distinctes. Réviser la provision avant engagement selon les mesures de capacité et le débit réel des écritures. Une estimation de coût ne constitue aucune autorisation de dépassement.
