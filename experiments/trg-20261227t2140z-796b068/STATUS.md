> Cette note décrit la collecte originale. La copie Git contient les données pseudonymisées et ses propres empreintes. Voir le [guide](README.md).

# État final · collecte partielle et ressources retirées

Au 28 décembre 2026, 184 unités sur 380 du plan réalisable sous kind ont un résultat. Le premier lancement principal date du 27 décembre à 22 h 14 min 22 s UTC et le dernier nettoyage d’essai du 28 à 01 h 59 min 00 s UTC, soit 3 h 44 min 38 s, arrêts compris. Le disque C approchait du seuil préétabli de 1 200 Mio. La pause entre essais a évité d’interrompre l’essai 184. La place libre est ensuite descendue à 1 198 Mio puis à 1 158 Mio avant la dépose du cluster. Le minimum pour recréer un cluster est de 1 450 Mio, hors marge pour finir la collecte. Aucune réduction du seuil, suppression de données utilisateur ou purge partagée.

| Série | Résultat opérationnel | Tentatives | Reste prévu |
|---|---|---:|---:|
| P1 partagée | 45 essais, comptés une seule fois dans P4 | 46 communes | 45 |
| P1 dédiée | 5 essais, 4 couvrent strictement 60 s sur les cinq flux | 5 | 5 |
| P2 | Bloquée, Cilium absent | 0 | 30 quarantaines et 10 témoins |
| P3 locale | Blocs 1 à 4 complets et 14/16 du bloc 5 | 83 dont 5 invalides | 82 vagues |
| P4 | Blocs 1 à 15 complets, 14 sans relance | 46 dont 1 invalide | 15 blocs |
| P5 | 15 paires à 120 et 13 à 180 | 56 bras | 32 paires |

Le [suivi par bloc](derived/blocks.csv) inclut les identifiants planifiés et les cellules non lancées. Les 190 tentatives principales comprennent 154 `ok`, 30 `failed` scientifiques et 6 `invalid`. L’effectif de 184 inclut les 30 résultats défavorables. Les quatre pilotes P1/P4 terminés, quatre vagues pilotes, deux bras pilotes P5, quatre calibrations exploitables et un contrôle d’identité sont séparés. Quatre autres tentatives préalables invalides sont archivées.

## Incidents et versions

- Avant gel, la sonde Linux a rencontré un répertoire non exécutable. Son installation éphémère a été déplacée dans `/var/tmp` des nœuds de campagne. L’interruption contrôlée du pilote a ensuite vérifié la reprise. La sonde de charge P3 a été limitée au CPU et à la mémoire. L’identité de processus P5 a été renforcée après une divergence du temps de démarrage Prometheus.
- Lors du bloc 3 de P4 un CID bref n’a pas pu être lié avec certitude à son PID. La première tentative est invalide, les observations restent dans [sa trace](raw/main-p4-b03-sigterm-78f14ec7fd78/). La même unité a été relancée. Le saut UTC observé dans le bloc 1 ne rend indisponible qu’une sensibilité à 500 ms.
- Les statistiques du kubelet ont expiré dans cinq tentatives de taille 80, dont deux pour la même unité `p3-04-80-4`. La v1.1 est entrée en vigueur le 28 à 01 h 15 min 42 s UTC après 153 tentatives principales. Seule la sonde de charge à 80 bénéficie de 20 s par appel et 23 s pour le sous-processus. Les 37 tentatives suivantes conservent le même ordre et les mêmes règles scientifiques.
- Les sept sessions bornées ont des reçus `logs/run-*.exit`. Six s’arrêtent sur incident instrumental, la dernière sur `requested pause`. Aucune session n’a signalé la fin du plan entier. Les 1 834 contrôles actifs de `logs/monitor.jsonl` indiquent trois nœuds prêts, avec au moins 1 208 Mio libres sur C et 5 420 Mio disponibles sous Linux.

## Ressources et coût

Le calcul a été effectué sur `kind-trg-796b068` dans Docker Desktop sur WSL2. Un contrôle et deux workers ont été réservés à cette campagne. Les 209 namespaces de toutes les étapes ont 209 reçus de suppression. Les 13 Pods système sont restés Running avec les mêmes UID avant la dépose. Le [contrôle final](inventory/cleanup.json) ne trouve aucun namespace ou objet TRG résiduel, aucun volume restant ni kubeconfig de campagne. Les trois nœuds dédiés et la CRD locale ont disparu avec le cluster le 28 à 02 h 05 min 20 s UTC.

Docker Desktop, lancé pour l’expérience, a remis en route deux conteneurs locaux préexistants. Il est resté actif afin de ne pas interrompre ceux-ci. Aucun accès Kubernetes à leurs applications, aucune suppression ni modification de leurs dépôts. Leur état applicatif interne n’a pas été vérifié.

Le registre privé ACR Basic `trglabregistry` était seul dans `rg-trg-lab`, East US. Il a servi à la création des références OCI par dépôt des manifestes et à leur stockage. Les configurations et la couche ont été assemblées localement. Les 81 blobs et 80 manifestes ont été contrôlés. L’archive `tmp/images.oci.tar` et les [reçus distants](inventory/acr-receipts.json) sont conservés. Le registre et son groupe ont été supprimés. Une interrogation indépendante du 28 à 02 h 04 min 57 s UTC confirme le groupe absent, aucune correspondance dans la liste des registres et `lab-aks` toujours arrêté. Aucun démarrage ni création de VM Azure, de GPU, de tâche ACR ou d’extension de journalisation.

Le [tarif relevé](inventory/price-acr.json) est de 0,1666 USD/jour. De la création à la fin de la commande de suppression, 3,886 h au plus donnent environ **0,027 USD de base au prorata**, avant arrondis, trafic ou taxes. Budget autorisé de 1 USD. Aucun total facturé n’a été obtenu. [Preuve Azure](inventory/azure-cleanup.json) · [Tarification Microsoft](https://azure.microsoft.com/en-us/pricing/details/container-registry/) · [API des prix](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices)

## Reprise et conservation

Avant dépose, la reprise vérifiée depuis la racine WSL reposait sur `python3 -m src.runner recover` si besoin puis `bash tools/session.sh` après levée de la pause. La première unité non exécutée est `p3-05-40-8`. Le contexte et sa clé ont été supprimés. Une nouvelle collecte nécessite une nouvelle cible dédiée, de l’espace disponible, des identités réinventoriées et un protocole de continuation distinct. Il ne faut pas réaffecter les anciens UID ni inclure ces essais dans une série de VM Azure. Aucune tâche n’est laissée en arrière-plan pour collecter des mesures.

Pour le rejeu hors ligne, suivre le [README](README.md). Les [vérifications](VALIDATION.md) et le [rapport](RAPPORT_TRG_AZURE_FR.md) sont indépendants du cluster.
