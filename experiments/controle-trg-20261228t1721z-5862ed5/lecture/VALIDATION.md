# Validation indépendante du 28 décembre 2026

## Provenance

| Élément | Empreinte SHA-256 |
|---|---|
| Manifeste de livraison privé 2.0 | `f4954454491d026bbc85fb34c6cb892575e4725b94443c4b8e4ae60e7f7e05b1` |
| Protocole gelé 2.0-kind | `aba7dc968b98679e563223a7772ef5d699203fa3bad8c08a7b85fada03a3821d` |
| Protocole gelé 2.1-kind | `696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f` |
| Rapport commun des quatre relectures sous verrou | `a78e45b3efc2aaf24316d25041147595316b24490f76fc1290dcde5eace8cc7d` |

Les 8 206 fichiers du [périmètre antérieur](export/protected.json) correspondent aux deux inventaires privés antérieurs, dont 3 952 fichiers du dépôt, 19 de sauvegarde, 2 409 de décembre, 1 823 de la référence et trois archives. Aucune différence ni indisponibilité dans ce périmètre. La comparaison binaire reste limitée aux fichiers enregistrés, sans accès à d’autres espaces éditoriaux distants. État Git local identique. Les originaux et leurs inventaires nominatifs restent privés. Les 2 364 sommes du manifeste de la reprise privée ont été contrôlées avant et après. Les fichiers temporaires et les nouveaux rapports ne remplacent aucun manifeste gelé.

## Exécutions vérifiées

- Python 3.12.16 et cryptography 48.0.1. Les 1 822 empreintes de la référence sont conformes. Les [78 tests](logs/tests-ref.log) passent. Le [rejeu neuf](logs/replay-fresh.log) d’une copie jetable en mémoire produit 45 fichiers identiques, 198 unités rejouées dont des essais hors série, 93 519 événements instrumentaux et 8 126 signatures principales vérifiées.
- Les [120 tests de la reprise 2.0](logs/tests-2.0.log) et les [24 contrôles analytiques](logs/audits-2.0.log) passent. La [reproduction dans des répertoires neufs](logs/reproduction.log) reconstruit les files, les 29 fichiers dérivés et trois figures à l’identique. Les cohortes historiques de 370 et 90 essais et les 63 empreintes restent séparées.
- Les [137 tests 2.1](logs/tests-2.1.log) passent, dont 14 tests des contrats de résultat et trois tests du contrôle des namespaces Helm. Les [18 tests externes](logs/test-external.log) couvrent huit cas d’image et dix contrôles de rapport, de filiation et de fermeture. Les tests de versions successives se recouvrent.
- Le correctif local a passé `git apply --check` sur la copie privée 2.0 sans application. Les plans et les deux protocoles sont archivés à part. La copie légère a été vérifiée contre ses 134 entrées et ses 20 supports. Les trois contrôles de l’image de nœud gardent la même logique.
- Kind v0.31.0, Docker 29.6.1, kubectl v1.36.1 et noyau 6.6.87.2-microsoft-standard-WSL2 correspondent aux contrôles. Sur ce moteur, le digest du dépôt et l’identifiant local de `kindest/node:v1.35.0` concordent. Les [80 identités OCI](checks/IMAGES.md) et les liaisons historiques sur les deux workers sont vérifiées. Les contrôles CRI sur les futurs workers restent à faire.
- Le [rendu P2](checks/P2_OFFLINE.md) avec Helm v3.18.6 et Cilium 1.20.6 a été contrôlé deux fois hors cluster. L’empreinte du chart est `f7039072dc5b78e038aa6327deb37f6e74f9a0a659b9a2113e9616aab750d46a`. La disponibilité des images distantes, les agents, les verdicts et la restauration restent à qualifier sur place.
- Les revues 2.0 et 2.1 des deux voies renvoient zéro essai récent vérifié. Chaque exécution de `complete.py` a renvoyé 2, tout comme chaque contrôle de voie et le contrôle global. Les rapports, empreintes et codes sont dans les quatre sous-répertoires de `checks/`. La copie du filtre 2.1 rejette une mauvaise filiation, une modification d’ordre et des identifiants incohérents. Aucun filtre de couverture n’a renvoyé 0.
- Le contrôle portable du ZIP compare le manifeste et les rapports, recalcule les effectifs et plusieurs métriques à partir des exports. Une modification dans une copie jetable du CSV des tentatives provoque le code 3. Le code 2 du lot intact indique une couverture partielle.

## Écarts et corrections de préparation

Le premier contrôle de la copie légère s’est interrompu au code 1 avant filtre faute de `matrix.json`. Le fichier a été repris à l’identique après vérification de son empreinte dans le manifeste 2.0. Voir [incident](checks/2.1-kindnet-precheck/incident.txt). Une première tentative de rejeu depuis la référence vers un répertoire externe a été refusée par le contrôle de destination. La nouvelle copie privée jetable sur tmpfs a respecté le répertoire de sortie prescrit. Les six invalides historiques ont une preuve de session, sans reçu de résultat individuel. L’export les distingue explicitement.

Le laboratoire neuf reste à qualifier. Les simulations de refus, la concordance d’un chart et les calculs historiques ne démontrent ni une révocation réelle supplémentaire ni une quarantaine. Le verdict de complétude est **partiel**.
