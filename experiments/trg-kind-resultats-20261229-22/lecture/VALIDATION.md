# Validation du lot kind 2.2

## Provenance et intégrité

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

## Capacité et accès exclusif

La récupération Docker autorisée a retiré deux conteneurs, leurs deux volumes et les images précédentes. Le compactage hors ligne du seul disque Docker a réduit son fichier de 40 209 743 872 à 3 621 781 504 octets. [Reçu Windows](checks/compact.jsonl). Aucun disque de distribution déplacé. [Kindnet](checks/first-check.json) disposait de 35 314 Mio sur C et [P2](checks/first-check-p2.json) de 28 536 Mio. Les limites de départ de 4 096 et 12 288 Mio s’appliquent successivement. Le contrôle 8 192 Mio après création P2 est passé avant installation. La limite d’arrêt de 1 200 Mio est conservée.

Le lab utilise Ubuntu 22.04 sous WSL2, noyau 6.6.87.2, Docker 29.6.1, kind 0.31.0, kubectl 1.36.1, deux nœuds de travail et un contrôle par cible. [Identité des images](checks/IMAGES.md). L’ID local et le digest de registre vérifiés de kindest/node v1.35.0 concordent. Les 80 références OCI de la voie kindnet ont été contrôlées. Aucun registre payant ni calcul cloud. Le [contrôle Helm hors ligne](checks/P2_OFFLINE.md) précède le [reçu réel de l’installation](checks/p2-installation.json).

Les [coûts instrumentaux](export/probe-cost.csv) montrent, pour les pilotes, 2,301 secondes CPU de gestionnaire sur le long, 0,720 à 1,597 pour les trois profils courts, 0,712 à 6,510 pour les quatre tailles P3 et 1,030 à 1,047 pour les pilotes P5. Ces mesures englobent la gestion de l’essai. Elles n’isolent pas un surcoût causal par sonde. Parmi les essais rejoués, les relevés périodiques indiquent au moins trois nœuds prêts, 6 160 Mio de mémoire disponible et 28 495 Mio sur C. Les interruptions sont décrites séparément.

## Traçabilité

Les [tentatives](export/new-attempts.csv) sont indexées par étape, voie, ID logique, version, tentative, première issue et `retry_of`. Les [3 342 références de preuves](export/proofs.csv) portent les tailles et empreintes des fichiers liés aux tentatives de la reprise. Leur nombre n’est pas le dénominateur des essais. Le [journal des tranches](etapes/tranches.csv) et les [bilans intermédiaires](etapes/) distinguent interruption, contrôle et reprise. Les journaux complets, clés, adresses, kubeconfigs, identifiants de machine, images et binaires restent privés. Les fichiers sources ayant des identifiants personnels ou des adresses de test ont été écartés. Le manifeste public porte seulement sur les fichiers distribués.

Les bilans partiels conservent les deux lectures de processus défaillantes de B05 ciblé, la lecture de B16, le témoin dégradé du long 06, les trois interruptions d’horloge P5 et le refus initial de P2. Le code de sortie de chaque tranche est celui du reçu du lanceur. La sélection des observations valides peut dépendre de la durée du remplaçant. Les contrôles ciblés ne reconstruisent aucun PID historique.

Le vérificateur indépendant rejoue le calcul des rapports et des figures depuis les tables pseudonymisées avec un dossier temporaire neuf. Une copie jetable dont un octet de CSV a été modifié est refusée au code 3. Les intervalles temporels de mesure sont distincts des IC à 95 %. Le bootstrap utilise des blocs, des vagues ou des paires entières. Les familles de tests et leurs corrections sont explicitées dans les synthèses. La [recette](REJEU.md) distingue ce contrôle de la validation sur les preuves privées.
