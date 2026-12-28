# Dossier expérimental TRG · reprise du 28 décembre 2026

**État partiel.** Les mesures disponibles couvrent 184/420 unités et 0/39 contrôles indépendants. La capacité de C a empêché la création des deux clusters. Le dossier contient le rejeu de décembre, le recalcul indépendant, les adaptations de mesure et les preuves de blocage. Aucune nouvelle observation de cluster.

[Verdicts et événements par question](checks/verdicts.csv) · [275 lacunes avec commande et cause](checks/gaps.csv)

1. Lire le [rapport par question](RAPPORT_TRG_KIND_FR.md), puis l’[état de reprise](STATUS.md).
2. Examiner les [420 unités](coverage.csv), les [190 tentatives](attempts.csv), les [236 manquantes](missing.csv) et les [39 contrôles](supplementary.csv).
3. Consulter les [anomalies](derived/anomalies.csv), les [chronologies](derived/chronologies.csv), les [figures](figures/) et les notes détaillées [P1/P4](checks/P14.md), [P2](checks/P2.md), [P3](checks/P3.md), [P5](checks/P5.md) et [OCI](checks/OCI.md).
4. Vérifier la [validation](VALIDATION.md), le [protocole d’origine](plans/parent.yaml), l’[avenant](plans/amendment-2.0.json), le [protocole gelé](protocol.yaml), les [recettes](inventory/RECETTES.md) et les [différences de code](diff/changes.csv).

Le dossier privé autonome sous WSL2 contient `baseline`, `continuation` et `runtime`. La copie Windows est une sélection pseudonymisée de consultation avec son propre manifeste et les scripts de calcul. La référence, les dépendances locales, les exécutables et les preuves privées restent dans le dossier complet. Les instructions d’exécution concernent le dossier privé. Dans la copie de consultation, les adresses réseau factices de test ont été remplacées par des adresses de documentation. Le diff destiné à une application exacte est celui du dossier privé.

Le répertoire `tools` de la reprise est distinct de `baseline/tools`. Le script `tools/reproduce.py` produit et compare de nouvelles sorties dans un dossier temporaire. Le contrôle `tools/complete.py` doit encore échouer à ce stade. Le SHA-256 du protocole est `aba7dc968b98679e563223a7772ef5d699203fa3bad8c08a7b85fada03a3821d`. Aucun commit ni envoi.
