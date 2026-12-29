# Validation du lot kind 2.2

## Reprise du 29 décembre à 09 h 26 UTC

La [référence e6fff33](checks/base-e6fff33.json) a été relue depuis un clone distant. Les 379 fichiers correspondent à la copie livrée. Les 376 empreintes de l’archive sont conformes. Les 118 tests publics de cette référence rendent 0. Le [rejeu d’origine](checks/rejeu-e6fff33.log) rend 2. Le protocole, le contrôleur, les plans et les reçus de référence restent inchangés.

| Étape | Résultat et interprétation |
|---|---|
| [Diagnostic](synthese/diagnostic/DIAGNOSTIC.md) | 8 404 lectures sur quatre traces. Les appels noyau et les données de phase sont rapprochés sans retrait de saut. |
| [Préqualifications](synthese/prequalification/sessions.csv) | Les 481 lectures de la première fenêtre et les 481 de la nouvelle sont complètes. Les deux commandes ont rendu 75 avant toute collecte. |
| [Journal](checks/journal.json) | Même préfixe et même fin de 892 952 octets. [Aucune tentative ouverte](checks/complete.json). |
| [Revue des preuves privées](checks/review.log) | Code 0 sur 249 résultats repris. La couverture globale reste à 2. Les [filtres](checks/filtres.json) rendent 0 pour kindnet et 2 pour P2 et l’ensemble. |
| [P2](synthese/p2/summary.json) | L’unique tentative est celle du pilote 01 invalide avant révocation. Les [signatures](checks/signatures-p2.json) ont été revérifiées sur les originaux. |
| [Séries conservées](synthese/concordance/series.csv) | 380 résultats et 39 contrôles. Les empreintes des trois projections P1/P4 sont épinglées. Le [comparatif](checks/correction-p14.json) a été régénéré. |
| [Tests publics](checks/tests-stabilisation.json) | 177 tests dont 25 sur les sessions, 12 sur les journaux, 18 sur le rapport et 4 sur le diagnostic en plus des 118 précédents. |
| [Intégrité](checks/diff-protege.json) | Diff vide du dépôt principal. Les [empreintes avant](checks/protected-before.json) et [après](checks/protected-after.json) comparent les mêmes 8 206 fichiers. |

La vérification rouvre les observations pseudonymisées et régénère les tableaux, les graphiques et les rapports. Les jeux de test avec campagne complète ou horloge au seuil ne sont pas inclus dans les effectifs. L’absence de reçu de fermeture après une acquisition complète maintient le code 2. Un reçu contradictoire provoque le code 3. La fermeture de P2 est interdite sur ce lot partiel.

Les documents de référence ci-dessous décrivent les contrôles antérieurs. Les fichiers de la nouvelle copie qui portent les mêmes noms correspondent au dernier relevé. Les contrôles d’admission et la preuve d’une session scientifique sont distincts.

## Révision du 29 décembre à 08 h 31 UTC

La [référence intacte](checks/origine.json) correspond au commit `34f4612514f94c719c802485ce6d4d641a3187fc`. Les 335 fichiers Git correspondent aux octets locaux. Le manifeste contrôle les 332 entrées de son archive. [Le rejeu de référence](checks/rejeu-reference.log) rend 2. La version d’observation demeure 2.2. Les données privées et les entrées gelées sont conservées.

| Contrôle de cette révision | Code | Portée |
|---|---:|---|
| [123 tests](checks/tests-revision.json) | 0 | 39 P1/P4, 25 P2, 22 P3, 37 P5, dont 118 exécutables publiquement |
| [Procédure P2](export/prequalification/recu.json) | 75 | Refus de la préqualification avant ouverture d’une tentative |
| [Revue privée](checks/review.log) | 0 | 249 résultats rejoués, dont les pilotes et calibrations |
| [Contrôle de couverture privé](checks/exit-codes) | 2 | Il manque P2 |
| [Filtres](checks/filtres.json) | 0 / 2 / 2 | kindnet, P2, ensemble |
| Rejeu public du lot | 2 attendu | Les 40 emplacements de P2 et deux pilotes restent en attente |

Le [diff Git du dépôt principal](checks/diff-protege.json) est vide, index inclus. Le contrôle `git diff --no-ext-diff --exit-code 796b068f7323cc06455b6a17346aa0790b81ef3a --` compare le répertoire de travail à la référence TRG. Les [8 206 empreintes avant](checks/protected-before.json) et [après](checks/protected-after.json) concordent, sans fichier indisponible dans cet inventaire. Le [correctif P1/P4](diff/correction-p14.patch) concerne le calcul de la synthèse. Le [comparatif](checks/correction-p14.json) contrôle chaque ligne et chaque champ temporel. Un premier rejeu de travail a refusé au code 3 le reçu PUT qui référençait l’ancienne table. Le recalcul complet a changé uniquement l’empreinte d’entrée de `essais.csv` dans [ce reçu](synthese/p14-put/put-controle.json). Les estimations PUT sont identiques.

Le [contrôle avant](checks/cible-avant.json) et le [contrôle après](checks/cible-apres.json) ont vérifié sous verrou les UID, les ressources, les versions et les deux sauvegardes. Les versions constatées sont Helm 3.18.6, Cilium 1.20.6 et Hubble 1.20.6 sur trois agents. Le journal est stable. Les [trois lectures v1](checks/signatures-p2.json) ont été vérifiées sur les originaux. Une nouvelle extraction du pilote depuis la sauvegarde donne les mêmes observations publiques. Le [rejeu public P2](analyse/p2/REJEU.md) ne permet aucune conclusion sur le blocage effectif sans mesure complète. Les cas de test en mémoire ne comptent jamais dans le plan.

L’[index des preuves](export/proofs.csv) contient 3 342 références pour la reprise. Les [raccordements](synthese/concordance/) contrôlent l’identité des 420 unités, les liens des 39 contrôles et les 16 qualifications. Le registre ne présente aucune tentative ouverte. La [liste des manquants](export/missing.csv) et le [rapport](RAPPORT_TRG_KIND_FR.md) datent de cette révision. Les reçus d’étapes et le bilan de 01 h 51 UTC conservé dans `export/ARRET_FR.md` décrivent les arrêts antérieurs.

## Historique des contrôles de la campagne

### Provenance et intégrité

- Référence du code TRG `796b068f7323cc06455b6a17346aa0790b81ef3a`. Mesures du 27 décembre `3b4e2d18a7b9ae707c9622fcc2e1520b69b306c4`. Livraison du 28 décembre `5862ed52a6006419e8b965f59759e3e4362739ab`. Contrôle antérieur `b3864e49870f71ca43d80cf394a0c02be7dc4d93`.
- Python 3.12.16 et cryptography 48.0.1. Les 1 822 empreintes de décembre, les 78 tests, les 45 fichiers reconstruits, les 93 519 événements instrumentaux et les 8 126 signatures principales ont été contrôlés dans la copie de rejeu. [Journaux](reference/logs/) et [recettes de la référence](reference/inventory/RECETTES.md).
- Les 133 entrées instrumentales 2.0 ont été retrouvées, 55 dans la copie de consultation et 78 ressources privées complémentaires. Les 2 364 fichiers du manifeste privé de livraison restent conformes. Les mises à jour du journal actif ne sont pas des entrées gelées. Aucun manifeste de référence n’a été remplacé.
- Les [8 206 fichiers protégés au départ](checks/protected-initial.json) concordent avec la [relecture finale](checks/protected-final.json). Aucune indisponibilité dans le périmètre des empreintes de départ. Le périmètre n’atteste pas de fichiers extérieurs à cet inventaire. Le dépôt de travail principal reste inchangé.

| Protocole | SHA-256 |
|---|---|
| 2.0-kind | `aba7dc968b98679e563223a7772ef5d699203fa3bad8c08a7b85fada03a3821d` |
| 2.1-kind | `696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f` |
| 2.2-kind | `dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b` |

Les [avenants](v2.2/trg-kind-20261228t1329z-3b4e2d1/plans/) gardent la graine 20261227, les 196 + 40 lignes manquantes et les 39 contrôles. Les [correctifs](diff/) isolent le refus de statut absent, le verdict P5 calculé seulement sur preuve de complétude, le contrôle du namespace Helm et la réparation de collision entre la cible de campagne et la cible du lien CID–PID. Les algorithmes et actions de TRG sont inchangés. Le journal de 2.2 commence par le préfixe 2.1 contrôlé octet par octet. Les trois pilotes acceptés en 2.1 ne sont pas relancés. Les deux tentatives invalides de métadonnées sont reliées à leurs reprises. Les [137 tests instrumentaux](checks/tests22.log) passent.

### Capacité et accès exclusif

La récupération Docker autorisée a retiré deux conteneurs, leurs deux volumes et les images précédentes. Le compactage hors ligne du seul disque Docker a réduit son fichier de 40 209 743 872 à 3 621 781 504 octets. [Reçu Windows](checks/compact.jsonl). Aucun disque de distribution déplacé. [Kindnet](checks/first-check.json) disposait de 35 314 Mio sur C et [P2](checks/first-check-p2.json) de 28 536 Mio. Les limites de départ de 4 096 et 12 288 Mio s’appliquent successivement. Le contrôle 8 192 Mio après création P2 est passé avant installation. La limite d’arrêt de 1 200 Mio est conservée.

Le lab utilise Ubuntu 22.04 sous WSL2, noyau 6.6.87.2, Docker 29.6.1, kind 0.31.0, kubectl 1.36.1, deux nœuds de travail et un contrôle par cible. [Identité des images](checks/IMAGES.md). L’ID local et le digest de registre vérifiés de kindest/node v1.35.0 concordent. Les 80 références OCI de la voie kindnet ont été contrôlées. Aucun registre payant ni calcul cloud. Le [contrôle Helm hors ligne](checks/P2_OFFLINE.md) précède le [reçu réel de l’installation](checks/p2-installation.json).

Les [coûts instrumentaux](export/probe-cost.csv) montrent, pour les pilotes, 2,301 secondes CPU de gestionnaire sur le long, 0,720 à 1,597 pour les trois profils courts, 0,712 à 6,510 pour les quatre tailles P3 et 1,030 à 1,047 pour les pilotes P5. Ces mesures englobent la gestion de l’essai. Elles n’isolent pas un surcoût causal par sonde. Parmi les essais rejoués, les relevés périodiques indiquent au moins trois nœuds prêts, 6 160 Mio de mémoire disponible et 28 495 Mio sur C. Les interruptions sont décrites séparément.

### Traçabilité

Les [tentatives](export/new-attempts.csv) sont indexées par étape, voie, ID logique, version, tentative, première issue et `retry_of`. Les [3 342 références de preuves](export/proofs.csv) portent les tailles et empreintes des fichiers liés aux tentatives de la reprise. Leur nombre n’est pas le dénominateur des essais. Le [journal des tranches](etapes/tranches.csv) et les [bilans intermédiaires](etapes/) distinguent interruption, contrôle et reprise. Les journaux complets, clés, adresses, kubeconfigs, identifiants de machine, images et binaires restent privés. Les fichiers sources ayant des identifiants personnels ou des adresses de test ont été écartés. Le manifeste public porte seulement sur les fichiers distribués.

Les bilans partiels conservent les deux lectures de processus défaillantes de B05 ciblé, la lecture de B16, le témoin dégradé du long 06, les trois interruptions d’horloge P5 et le refus initial de P2. Le code de sortie de chaque tranche est celui du reçu du lanceur. La sélection des observations valides peut dépendre de la durée du remplaçant. Les contrôles ciblés ne reconstruisent aucun PID historique.

Le vérificateur indépendant rejoue le calcul des rapports et des figures depuis les tables pseudonymisées avec un dossier temporaire neuf. Une copie jetable dont un octet de CSV a été modifié est refusée au code 3. Les intervalles temporels de mesure sont distincts des IC à 95 %. Le bootstrap utilise des blocs, des vagues ou des paires entières. Les familles de tests et leurs corrections sont explicitées dans les synthèses. La [recette](REJEU.md) distingue ce contrôle de la validation sur les preuves privées.
