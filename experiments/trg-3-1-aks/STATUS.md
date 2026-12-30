# TRG 3.1 sur AKS · 88 essais

**88/88 essais vérifiés (100,00 %).** Le dénominateur réduit est propre à AKS. La [référence kind de 420 unités](https://github.com/ihsenalaya/trust-revocation-gap/blob/76c01618f5ec49505b9accba4ce3d8e60745bc19/experiments/trg-kind-watch-25-20261229/lecture/bilan/coverage.csv) reste inchangée. Le fichier [couverture.csv](direct88/couverture.csv) fixe les identifiants avant les mesures P1 à P4.

| Série | Vérifiés | Prévus | Restants | Choix |
|---|---:|---:|---:|---|
| P1 | 10 | 10 | 0 | Dix suivis longs |
| P2 | 8 | 8 | 0 | Deux premiers blocs, trois quarantaines et un témoin par placement |
| P3 | 32 | 32 | 0 | Deux premiers blocs complets, 16 combinaisons par bloc |
| P4 | 18 | 18 | 0 | Première occurrence de chaque ordre, blocs 01, 02, 05, 08, 11 et 13 |
| P5 | 20 | 20 | 0 | Dix paires déjà vérifiées au changement de périmètre |

P5 comprend quatre paires H31/HC et six paires HG. Dans HG, l’échéance repart du début du contrôle. Les [huit bras initiaux](runs/hc-20261230/cumul-p5-20261230.csv), les [douze bras HG](runs/p5-direct/p5.csv) et leurs [mesures par priorité](runs/p5-direct/priorites.csv) restent distincts. Les 240 révocations ont été détectées à 10 s. Détection et fraîcheur ne sont pas interchangeables. Ces données ne suffisent pas à établir une supériorité à coût égal.

Les [trois paires supplémentaires déjà lancées](direct88/hors-perimetre/p5-r11-r13.csv) et leur [rejeu](direct88/hors-perimetre/rejeu.json) restent hors du total de 88. La coupure suit la date du changement de périmètre, indépendamment du résultat. Le [tableau initial](coverage.csv) reste le relevé antérieur à la réduction. Les [triplets Adaptive88 sur AKS](adaptive88/aks/RESULTATS.md) sont des contrôles complémentaires exclus des 88.

## Mesures supplémentaires vérifiées

[P1 et P4](direct88/p14.csv) · 28 essais vérifiés, dont 19 favorables, 9 défavorables et 0 censurés.

[P2](direct88/p2.csv) · 8 essais vérifiés, dont 8 favorables, 0 défavorables et 0 censurés.

[P3](direct88/p3.csv) · 32 essais vérifiés, dont 32 favorables, 0 défavorables et 0 censurés.

[Interprétation et écarts de mesure](direct88/LECTURE.md) · [Test logiciel Adaptive](adaptive88/README.md).

## Clôture du registre réduit

Le [bilan par profil et par série](direct88/BILAN_AKS.md) est recalculé par `python3 -I -B direct88/bilan_aks.py`. Les neuf remplacements P1/P4 sont conservés avec leur [chronologie](direct88/p14/chronologie.json). Pour les 28 essais, une disparition Linux a ensuite été constatée dans la fenêtre observée. Le suivi ne démontre ni l'absence de travail utile pendant la révocation ni l'absence de retour hors fenêtre.

Le succès du critère API sur P3 ne vaut pas confirmation du canal d'application. Voir le [détail des 23 canaux en échec](direct88/p3v2/ETATS.md). La [validation 3.2](https://github.com/ihsenalaya/trust-revocation-gap/tree/experiments/trg-3-2-aks/experiments/trg-3-2-aks) garde ses propres identifiants, mesures et dénominateurs. Aucune mesure de cette branche ne remplace un essai du registre réduit.
