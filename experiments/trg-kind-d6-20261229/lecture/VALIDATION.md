# Validation de TRG 2.3 · Session s02

## Périmètre et provenance

La [référence 2f23927](checks/base-2f23927.json) contient 548 entrées dans son manifeste. Les deux arbres instrumentaux 2.2 et 2.3 ont été comparés par empreintes au lot précédent. Le [protocole 2.3](v2.3/trg-kind-20261228t1329z-3b4e2d1/protocol.yaml) conserve le SHA-256 `4dd0be4577c777a4eb1dd95a743eb2d54b43efa9a6f60afd3d2dba35f72a9d69`. Le [différentiel des empreintes](diff/revision-2f23927.csv) omet son propre fichier et le manifeste. La suspension de la cible reste archivée dans le lot précédent. Les données de la phase 2.2, dont les deux refus d’horloge et la tentative invalide, sont conservées.

Les [8 206 contrôles avant](checks/protected-before.json) et [après](checks/protected-after.json) ne relèvent ni modification ni indisponibilité sur le périmètre historique vérifié. Le [diff Git du dépôt de travail](checks/diff-protege.json) est vide, y compris dans l’index. Les registres principaux et les 39 contrôles n’ont pas été complétés avec des pilotes. Le [contrôle P1/P4](checks/correction-p14.json) conserve les 30 verdicts historiques rétablis. Les totaux défavorables atteignent 5/10 pour les longs et 61/90 pour les courts.

## Intervention et admission

L’[installation](export/docker/intervention.json) a abouti, code 0. Le moteur local est passé de 29.6.1 à 29.10.2 et Desktop de 4.82.0.233772 à 4.103.0.249122. Le démarrage de Docker Desktop a suffi à rétablir les trois conteneurs. Une indisponibilité transitoire de WSL a précédé le rétablissement. Les [identifiants, ports, volumes et images CRI](checks/identite-d6.json) concordent. Deux adresses attribuées automatiquement ont permuté. Les adresses observées dans Kubernetes, Docker et Cilium concordent après reprise. Le contexte dédié, l’empreinte de configuration et les UID protégés sont conservés. Le cluster n’a pas été recréé.

Le raccourci Linux de kubectl manquait après installation. Seul le lien absent a été rétabli vers le binaire fourni par Desktop, version 1.36.1, SHA-256 `c70d612e8c4f467bba5efd7f442beaf7814f9574907062466fdc71fa2d244a57`. Son identité binaire avec une distribution amont ou le client antérieur n’est pas établie. La configuration dédiée a servi à [vérifier la cible](checks/cible-reprise.json). Les nœuds Kubernetes 1.35.0 sont ceux du cluster d’origine. Les trois agents Cilium et Hubble sont en version 1.20.6. Le [contrôle avant collecte](checks/cible-prequalification-d6.json) constate 7 006 Mio libres sur le volume Windows et aucune tentative ouverte. La préparation du contrôle externe a d’abord échoué en l’absence du fichier adjacent d’empreinte. Une copie identique de l’empreinte publiée a rétabli cette vérification avant toute admission. Une seule nouvelle session a appelé le lanceur.

Le [domaine temporel](checks/domaine-d6.json) a été contrôlé. Les espaces de noms distincts possèdent les mêmes décalages monotones nuls. chronyd sélectionne PHC0, systemd-timesyncd Ubuntu est inactif. D5, OFF et D6 donnent respectivement 11,482438, 0,069922 et 0,078216 ms sur 160 s. Le [diagnostic complet](synthese/docker/DIAGNOSTIC.md) distingue les séquences successives et leurs limites. Le traçage a été retiré avant l’admission.

Sur 481 lectures à 250 ms pendant 120 s, s02 donne **33 614 ns** pour 5 000 000 ns admises. Les [contrôles en cours d’essai](synthese/prequalification/temporalite.csv) donnent 49 619 590 ns sur la tentative invalide et 61 566 ns sur la reprise. Un autre processus de tests a été observé sur l’hôte pendant la session. Son éventuel effet de charge n’est pas quantifié. Aucun second collecteur P2 n’a été identifié.

## Attribution, statut et sauvegarde

Le [journal](checks/journal.json) conserve les 1 294 lignes antérieures octet par octet. Les cinq lignes suivantes concernent une seule reprise du pilote 01. Le rejeu privé sous verrou vérifie les pièces, les signatures et les reçus. La vérification isolée de la première tentative recoupe les [trois lectures historiques](checks/signatures-p2.json). Les 29 lectures de la reprise comprennent quatre lectures de confiance initiale et 25 lectures de révocation. Le [rejeu indépendant](synthese/p2/attempts.csv) concorde pour les deux tentatives. Voir le [détail des flux, des événements et des bornes](synthese/p2-attribution/diagnostic.md).

Le [motif d’arrêt](checks/sortie-s02.json) est `unsuccessful P2 pilot` dans les prérequis, avant toute ouverture du 04. L’horloge a été admise. Le 01 reste `failed` et ne peut pas être répété pour changer le verdict. La perte de joignabilité est mesurée. L’attribution à la règle précise et l’efficacité sur le plan restent indéterminées. Les [11 observations de réalisation](export/p2-admission/realizations.csv) expliquent les refus de l’observateur. L’identifiant d’attachement CNI seul ne prouve pas l’identité du Pod.

Pour toute nouvelle campagne, valider au préalable dans une phase distincte la liaison entre l’identité du point de terminaison Cilium, l’UID du Pod, l’adresse surveillée et l’UID de règle. Contrôler notamment les changements d’UID, la réutilisation d’adresse et les règles ambiguës. Figer cette observation avant de nouveaux essais. Ne pas reclasser le pilote 01, réutiliser sa qualification ou ouvrir directement le 04.

| Contrôle | Code | Portée |
|---|---:|---|
| Installation, démarrage Desktop et contrôle privé de reprise | 0 | Cible d’origine accessible |
| Lanceur de s02 | 1 | Admission réussie puis refus du 04 |
| Revue privée de 250 tentatives, pilotes et calibrations inclus | 0 | Rejeu des éléments acquis |
| Complétude privée et script sous verrou | 2 | Acquisition incomplète |
| Filtres kindnet, P2, global | 0, 2, 2 | [Couverture par voie](checks/filtres.json) |
| Rejeu public P2 et diagnostic | 0 | Concordance des preuves exportées |
| Empreintes et 279 tests logiciels sur extraction vierge | 0 | Intégrité et tests hors collecte |
| Vérificateur public | 2 | 380/420, 39/39, 14/16, 0 tentative ouverte |

Le [contrôle après arrêt](checks/cible-apres.json) conserve la cible P2. Le [point de sauvegarde vérifié](checks/point-d6.json) contient 3 392 fichiers pour 296 938 084 octets. L’intégrité du point est contrôlée par relecture. Une restauration complète du stockage de Docker n’a pas été tentée. Il n’existe aucun reçu de fermeture P2.

## Portée du rejeu

Le [mode opératoire](REJEU.md) reproduit les synthèses et les graphiques depuis les données diffusées. Les [contrats](checks/CONTRATS.md) fixent les règles d’admission et de statut. Les contrôles privés s’appuient sur les preuves brutes, les identités réelles et les signatures. Les empreintes et projections publiques ne permettent pas d’authentifier seules le poste physique ou les originaux.
