# TRG 3.1 sur AKS · Priorité aux 420 unités

Au 30 décembre 2026 à 13 h 10 UTC, **4 bras P5 acquis sur AKS**, dont deux déjà vérifiés indépendamment. Les 2 suivants ont deux copies concordantes et attendent le rejeu privé de la tranche. Dernière paire [p5v3-120-23](runs/hc-20261230/r02-20261230.csv), PeriodicUniform 12/12, compteur 144 et Adaptive 12/12, compteur 140. [Scellés](runs/hc-20261230/r02-scelles.json).

Au 30 décembre 2026, 12 h 27 UTC, la paire principale **p5v3-120-07 est vérifiée sur AKS**. Deux unités sur 420, soit 0,48 %. La répartition est P1 0/10, P2 0/40, P3 0/160, P4 0/90 et P5 2/120. Les deux bras ont détecté les 12 changements chacun, sans censure. Les coûts sont de 140 et 144 GET. Une paire ne tranche pas la comparaison. Les qualifications distinctes HQ01 ont été annulées avant départ à la demande du responsable.

[CSV vérifié](runs/h31-20261230/p5-20261230.csv) · [Résultats et limites](runs/h31-20261230/RESULTATS_FR.md) · [Contrôles par unité](runs/h31-20261230/rejeu.json) · [Scellés](runs/h31-20261230/collecteur.json) · [Protocole](h31/PROTOCOL.md)

## Historique des points de contrôle

Point de contrôle du 30 décembre 2026 à 11 h 29 UTC. **Trois révocations signées hors matrice sur AKS. Q1 PASS, P2A02 et P2C01 FAIL, P2A01 interrompu avant décision.** Groupe expérimental isolé en France Central. Le périmètre historique reste intact. Les chiffres ci-dessous décrivent une file, jamais un taux agrégé d'efficacité. [Couverture par version](coverage.csv) · [Recettes Azure](evidence/azure-jobs.json) · [Contrôle des deux copies](evidence/preflight.json).

| Étape | Observation | Condition suivante |
|---|---|---|
| Infrastructure | 19 imports de fondation et 1 de garde Terraform sans mutation, deuxième plan sans changement | Arrêt indépendant et autorisation de tranche |
| Sauvegarde | Deux conteneurs GPv2, restauration synthétique depuis B | Test CSI sur disque monté, capacité et redimensionnement |
| Prototype | Huit images construites et relues, dont le contrôleur multi-artefacts, 32 tests | Admission, agent et observations sur deux nœuds |
| GitOps | Comptes de service et banc appliqués | Quatre Pods observés prêts |
| Admission | [Cosign et Kyverno](evidence/signatures.json) sur trois images de test, deux refus justifiés | Signatures des images réelles, politiques déployées, refus attribués |
| Bascule de test | [440/440 premières tentatives](evidence/tls.json) et 49 battements longs dans ACR | Vérifier sur AKS avec ingress-nginx |
| Cluster | [Arrêt du cluster et du pool confirmé](runs/ap202-20261230/azure.json) à 11 h 28 min 44 s UTC | Aucune VM auxiliaire et aucun groupe ACI |
| Expériences | [CRD installée et relue](runs/ata1-20261230/installation.json) | P2C01 avec statut persistant, échec des sessions existantes, 0/932 unités de campagne |
| Audit final | En attente | Rejeu des mesures, comparaison des versions et arrêts vérifiés |

| Série Azure | Prévu | Tenté | Recevable | Favorable | Défavorable | Censuré | Inconclusif | Reste |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| P1, suivi long | 10 |0|0|0|0|0|0|10|
| P2, HTTP | 40 |0|0|0|0|0|0|40|
| P3, charge | 160 |0|0|0|0|0|0|160|
| P4, profils partagés | 90 |0|0|0|0|0|0|90|
| P5, ordonnanceurs | 120 |0|0|0|0|0|0|120|
| Contrôles supplémentaires | 39 |0|0|0|0|0|0|39|
| Qualifications d’origine | 16 |0|0|0|0|0|0|16|
| Témoins historiques appariés | 68 |0|0|0|0|0|0|68|
| Pilotes A/B/C | 6 |0|0|0|0|0|0|6|
| P2 TCP A/B/C | 72 |0|0|0|0|0|0|72|
| Évictions A/B/C | 72 |0|0|0|0|0|0|72|
| Pannes et témoins | 162 |0|0|0|0|0|0|162|
| Charge instrumentale | 9 |0|0|0|0|0|0|9|
| IngressNightmare initial | 34 |0|0|0|0|0|0|34|
| Kyverno séparé | 34 |0|0|0|0|0|0|34|

Les 898 premières positions et les 34 de l’avenant Kyverno sont séparées. Toute acquisition depuis la 2.5 reste hors de ces comptes. Les recettes ACI et builds ne remplissent aucune cellule scientifique. Voir [choix et filiation](plans/AVENANT.md).

## AP203 puis P5 · session préparée en Azure

[Contrat](ap203/PROTOCOL.md) · [Code et empreintes](ap203/SHA256SUMS) · [Versions, tâches, horaires](evidence/ap203-pin.json). ACR a reproduit le refus du client sur les vraies bornes AP202, exécuté sept tests de la sonde d'horloge et six tests des décisions. La connexion de contrôle précède maintenant le GET chronométré. Aucun changement de seuil. Le lancement unique est soumis à la garde externe, après le délai de reprise AKS. La commande de soumission commune est désormais ap203/submit.ps1, en remplacement des soumissions séparées. Les deux positions P5 démarrent seulement après relecture des scellés AP203 et si plus de 410 secondes restent disponibles. Aucun crédit expérimental pour la préparation.

## AP202 · refus avant acquisition le 30 décembre

[Reçu](runs/ap202-20261230/collector.json) · [Double relecture](runs/ap202-20261230/independent.json) · [Horloges](runs/ap202-20261230/clock.json) · [Bilan](runs/ap202-20261230/AP202_20261230.csv). Les 4 × 481 relevés sur 120 s respectent 5 ms de variation locale. Parmi les trois liaisons au collecteur, les deux liaisons cible et témoin sont recevables. Pour le client, la borne haute dépasse 5 ms. Aucune publication, aucune décision, aucun trafic mesuré. Les huit segments concordent entre comptes. AP201 et AP202 sont deux interruptions instrumentales de la même position avant le départ scientifique. Toujours zéro unité recevable sur 932. Les deux [qualifications P5](p5q/PROTOCOL.md) sont indépendantes.

## Reprise AP202 du pilote A-P2 · avant démarrage

[Avenant préenregistré](ap202/PROTOCOL.md) · [Versions, tâches Azure, tests et relecture](evidence/ap202-pin.json). L'analyse reproduit les deux marqueurs d'AP201 dans un groupe et rejette sept altérations. Les six régressions et les contrôles d'assemblage sont passés dans ACR. La tâche de reprise est enregistrée pour une seule tentative après 11 h 14 UTC. Aucun résultat de trafic ne découle de cet enregistrement.

## Pilote A-P2 · AP201 interrompu avant révocation

[Reçu](runs/ap201-20261230/collector.json) · [Rejeu](runs/ap201-20261230/independent.json) · [Cause](runs/ap201-20261230/diagnostic.json) · [Table](runs/ap201-20261230/AP201_20261230.csv). Les 96 échanges de calibration incluent une seule anomalie volontaire au numéro 81. Les neuf segments sont identiques sur les deux comptes. Après une publication TRUSTED signée, l'opérateur a produit deux calculs TRUSTED sur les mêmes UID et la même version d'objet, espacés de 23,957163 ms en UTC. Une seule relecture TRUSTED, ni label ni règle. Le contrôle `len(trace)==1` a interrompu le banc. Cause de la répétition non établie, aucun conflit HTTP déduit des seules traces. Aucun retrait, aucune émission principale et aucun délai de révocation mesurable. L'essai technique reste INCONCLUSIVE. Couverture inchangée à 0/932.

## Pilote officiel P2 du bras A · enregistré avant acquisition

[Unité trg31-pilot-A-P2](ap201/PROTOCOL.md) · [Paramètres et digests Azure](evidence/ap201-pin.json). AP201 emploie le contrôleur historique A-t0 sur un Deployment isolé et une phase de récupération sur de nouvelles sockets. Les essais précédents restent hors matrice. La construction du contrôleur dd1f et la vérification des 15 objets dd1h ont réussi. L'erreur de test sur dd1g est conservée. Seule la relecture des mesures permettra d'inscrire cette unité au bilan. Aucun bras B ou C annoncé.

## Pilote inter-nœuds P2C01 · FAIL · 30 décembre 2026

[CSV des huit flux](runs/p2c01-20261230/P2_TCP_20261230.csv) · [Collecteur](runs/p2c01-20261230/collector.json) · [Rejeu indépendant](runs/p2c01-20261230/independent.json) · [Fenêtres et réceptions](runs/p2c01-20261230/windows.json) · [Code et image](evidence/p2c01-armed.json). Pilote exploratoire distinct hors matrice, sans répétition de P2A02. Six signatures vérifiées, six écritures du statut relues. La génération 5 révoque, la 6 réautorise.

Sur 3 040 échanges, les quatre flux témoins ont réussi 1 520/1 520. Entre décision et réautorisation, la cible répond 4/964 fois, toutes avant le PATCH. Entre les deux PATCH, elle ne répond à aucun des 964 échanges complets. Les deux flux entrants commencent une séquence de cinq expirations entre 454,176 et 500,147 ms de la décision. Au retour, 120/120 succès sur de nouvelles connexions, 0/118 sur les deux sessions existantes dans les 15 secondes strictes. Les deux lecteurs concordent sur huit flux. Le [contrôle de récupération](runs/p2c01-20261230/recovery.json) retrouve 118 écritures locales sur les anciennes sockets et aucune réception correspondante chez le pair. Cet échec de récupération reste terminal. Les observations mesurent la joignabilité sans attribution eBPF.

## Installation du 30 décembre à 09 h 49 UTC

**ArtifactTrustAssessment est disponible.** [Reçu du serveur, livraison Flux et retrait des droits](runs/ata1-20261230/installation.json). GET initial 404, validation en dry-run 201, création 201, relecture 200 du même UID avec les conditions NamesAccepted et Established. Deux copies identiques. Fédération d'installation retirée avant livraison de l'essai. Les deux attributions temporaires ont été retirées et contrôlées à 09 h 50 min 01 s UTC. [Protocole P2C01](ata1/PROTOCOL.md).

## Première révocation sur AKS · q1 · 30 décembre 2026

[CSV](runs/q1-20261230/Q1_20261230.csv) · [Reçu du collecteur](runs/q1-20261230/collector.json) · [Flux et stockage](runs/q1-20261230/azure.json) · [Protocole](first/PROTOCOL.md). Code 41e02950117a1a20d9262d3f2f96725760519d2d. Le moteur TRG a vérifié la preuve signée, prescrit la quarantaine puis accepté une nouvelle preuve de confiance. L’adaptateur a modifié la règle et l’a restaurée. Les quatre flux ont réussi chacun 122 requêtes de référence. Sur les échanges entièrement contenus dans les 60 s après relecture de la règle, la cible présente 239/239 expirations dans chaque mode et le témoin 240/240 succès dans chaque mode. Début de la première séquence de cinq expirations entre 411 et 464 ms depuis le PATCH, puis cinq succès par flux après restauration. [Lecture des bornes](runs/q1-20261230/edges.json) sur les deux copies. Dans l’intervalle entre décision et réautorisation, 2/482 échanges complets vers la cible ont réussi. Les réponses 489 et 491 précèdent le PATCH. Dernière réponse à 203,415–229,085 ms de la décision. Après le PATCH, 0/480 succès avant réautorisation. La session d’origine a expiré à la tentative 495 avant le début de la fenêtre stricte. La séquence stricte débute à 699,456–725,141 ms de la décision et sa confirmation arrive à 1,879–1,906 s. Le témoin réussit 1 040/1 040 échanges au total. Pas d’attribution eBPF. [Arrêt du cluster et du pool confirmé](evidence/aks-restart-08.json) à 07 h 36 min 27 s UTC. Deux copies de 19 segments, 5 278 événements. [Rejeu indépendant](runs/q1-20261230/independent.json) PASS pour la perte de joignabilité et le retour, concordance avec le collecteur, dix signatures sur dix vérifiées par OpenSSL 3.0.2. Hors des 932 positions.

## Pilote de service TCP P2A01

[Protocole propre](p2first/PROTOCOL.md) · [Lanceur, images et garde](evidence/p2a01-armed.json) · [Contrôle indépendant](p2first/independent.py). **P2A01 interrompu avant décision**. Le [rejeu des deux copies](runs/p2a01-20261230/invalid.json) retrouve huit segments scellés, quatre horloges, zéro état de confiance, zéro événement TCP et aucune modification de politique. Le message est `appraise / internal`. La construction dd18 avait laissé le chemin temporaire et la synchronisation du répertoire sous `/evidence/q1`, hors du montage P2. Le code confirme la divergence, sans message système plus précis dans le reçu. Cette tentative invalide reste hors dénominateur. AKS et son pool sont arrêtés, opération achevée à 08 h 24 min 01 s UTC.

### Reprise P2A02

[Correctif](p2first/retry/AMENDMENT.md) · [Versions et garde](evidence/p2a02-armed.json) · [Reçu du collecteur](runs/p2a02-20261230/collector.json) · [CSV daté](runs/p2a02-20261230/P2_collecteur_20261230.csv).

**P2A02 exécuté, verdict du collecteur FAIL.** Révision 3d1b39af5c63b9e6dff7c533bde7ec1eb4ae83fb, reprise technique de P2A01. Les 3 040 créneaux ont donné lieu à une tentative. Sous politique, 0 succès sur 241 requêtes complètes pour chacun des quatre flux cibles. Le témoin réussit 1 520/1 520 sur la fenêtre entière. Le début des cinq expirations entrantes est mesuré entre 464,395 et 500,115 ms après l'évaluation de retrait. Après nouvelle décision TRUSTED et restitution de la règle, les connexions neuves retrouvent cinq réponses dans les deux sens. Aucun des deux sockets conservés ne les retrouve sous 15 s. Le défaut de récupération est conservé. Aucune attribution à eBPF. Deux copies scellées, 19 segments chacune.

[Analyse des fenêtres et des réceptions côté serveur](runs/p2a02-20261230/windows.json). Entre décision et réautorisation, une réponse par flux cible sur 241 échanges entièrement inclus. Les deux réponses entrantes 329 et 330 précèdent la mutation de la règle. Dernière réponse entrante à 215,832–251,480 ms de la décision. Du PATCH à la réautorisation, aucun succès sur 240 échanges par flux. Les deux flux sortants sont classés par UTC à titre descriptif. Les deux émetteurs persistants ont confié 241 messages chacun à leur socket pendant la restriction. Aucun de ces 482 identifiants n’apparaît à la réception applicative sur toute l’observation.

**[Rejeu indépendant](runs/p2a02-20261230/independent.json) et [CSV final](runs/p2a02-20261230/P2_TCP_20261230.csv)**. Six signatures vérifiées, 6 806 événements, huit flux concordants. Les nouvelles connexions réussissent 120/120 échanges entièrement observés pendant les 15 s de rétablissement. Les sessions conservées échouent sur 118/118. Échec scientifique terminal du pilote de service. L’arrêt du cluster, du pool et la fin de la garde externe sont [vérifiés](runs/p2a02-20261230/azure.json).

## Historique du déploiement

[Première fenêtre de déploiement](evidence/aks-restart-01.json) close avec le code 1 avant l’arrivée de la configuration de mesure. Le contrôleur de coût a constaté la disponibilité du cluster. Le script de gestion a terminé son attente plus tôt que prévu. L’arrêt est confirmé et les deux comptes ne contenaient aucun reçu de début.

[Orchestration Azure](first/cloud/README.md) et [échéance indépendante](evidence/aks-cloud-arm.json) pour l’essai signé. Le [protocole](first/PROTOCOL.md) exige l’émission effective d’une preuve et sa vérification par le moteur TRG avant la quarantaine adaptée. Aucun crédit pour une attribution eBPF, l’opérateur complet ou un essai du plan P2.

[Deuxième fenêtre](evidence/aks-restart-02.json) fermée automatiquement après un rapport incomplet de l’agent Flux. Aucun début d’essai, deux arrêts sur deux reprises. [Redemande ciblée](evidence/aks-cloud-recovery.json) programmée sous garde après la pause AKS, avec la même charge signée.

[Troisième fenêtre](evidence/aks-restart-03.json) close à 03 h 29 min 32 s UTC. La demande de réparation a reçu HTTP 200. Cinq contrôleurs Flux prêts sur six à 03 h 25, zéro relevé prêt sur cinq pour la source. Ni journal d’ouverture ni reçu de résultat. L’ancien lanceur n’appelait pas sa fonction de lecture de disponibilité. [Nouvelle programmation unique](evidence/aks-cloud-capacity.json) après correction, compteurs de mesures inchangés.

[Quatrième fenêtre](evidence/aks-restart-04.json) close à 04 h 19 min 17 s UTC. Conflit Azure 409 sur le changement de capacité du contrôleur de sources. Un seul relevé prêt sur cinq. Source non synchronisée. L’opération concurrente a ensuite expiré. [Reprise conditionnelle](evidence/aks-cloud-after-conflict.json) limitée à une fenêtre, avec lecture séparée des deux copies depuis Azure.

[Cinquième fenêtre](evidence/aks-restart-05.json) close à 05 h 09 min 54 s UTC. Au démarrage, le fournisseur a réaffiché Creating avant que les nœuds soient disponibles. Nouveau conflit 409. Aucune mesure, aucun changement de mémoire appliqué. [Source OCI compacte](first/bundle/README.md) construite et validée dans Azure. [Session unique](evidence/aks-cloud-oci.json) soumise pour cette voie à digest épinglé, sans nouvel essai de modification de l’extension.

[Sixième fenêtre](evidence/aks-restart-06.json) close à 05 h 53 min 02 s UTC. Flux a confirmé le digest OCI, les deux ConfigMaps sont conformes. La première lecture des métriques a échoué avant mesure. L'appel re.sub avait deux arguments au lieu de trois. [Correction du lecteur](evidence/aks-cloud-reader.json) et relecture obligatoire des six séries par Azure, cluster arrêté, puis exigence inchangée de six états prêts simultanés sur une nouvelle minute de fonctionnement.

[Septième fenêtre](evidence/aks-restart-07.json) close à 06 h 46 min 18 s UTC. Les six composants étaient prêts à 06 h 36. La première soumission de Q1 a reçu HTTP 201 à 06 h 37 min 17 s. Le serveur Kubernetes a refusé la validation préalable des Pods client et collecteur avant la création de leurs comptes de service. Aucun reçu de début sur les deux comptes. La mise à jour [Flux en deux étapes](first/bundle/split.json) conserve les 15 objets, la preuve signée prévue et les seuils.

[Reprise du déploiement](evidence/aks-cloud-split.json) soumise au minuteur indépendant, avec démarrage unique au plus tôt à 07 h 19 UTC. La [relecture des deux copies](evidence/aks-before-split.json) après l’arrêt précédent confirme l’absence de tentative. La télémétrie de disponibilité du service Flux ne permet pas de déduire une décision TRG.

## État actuel des prérequis

| Propriété vérifiée | Résultat | Ce qui reste à observer |
|---|---|---|
| Groupes de préparation archivés puis retirés | [10/10](evidence/retired.json) | Aucune suppression supplémentaire prévue |
| Quota ACI régional | [0/10 cœurs utilisés](evidence/archive-summary.json) | Vérifier le quota VM séparément avant création |
| Images construites et relues | 8/8 | Signatures et exécution sur les nœuds |
| Inventaire de gestion Azure dans le groupe | [15/15 lectures vérifiées](evidence/arm-read-02.json) après un premier écart de chemin du rôle | Contrôles de création et de coût, droits effectifs et arrêt armé |
| Contrôle indépendant d'inactivité | 1/1 sur ACI, 1 arrêt sur 1 exercice de perte simulée AKS | Reprises documentées, 2 mesures de service signées |
| Terrain AKS | 0/932 positions | Première qualification du cluster, disque, capteurs puis pilotes |

Le [relevé antérieur au déploiement](evidence/power-after-inventory.json) ne contient aucun groupe ACI, aucun cluster et aucun workflow actif. Les premières tâches ACR ont atteint un état terminal. Les échecs de préparation restent documentés. Les [deux inventaires](retire/review-inventory.ps1) ont été relus et contrôlés sur les deux comptes. Les 15 lectures ne constituent pas les 20 contrôles d’admission du calcul. Le refus de tâche lié au quota est levé. Le poste utilisateur n'héberge aucun résultat privé.

Le [rejeu d’admission](evidence/gate-replay.json) a retrouvé 35 pièces identiques sur les deux comptes et confirmé 13 contrôles sur 20. L’[avis défavorable](evidence/gate-02.json) reste applicable au module complet. Les accès hérités et l’isolation des écritures ne sont pas résolus. Ces contrôles de campagne ne conditionnent pas les deux mesures de service autorisées séparément.

L’[exercice indépendant](terraform/powercheck/README.md) porte exclusivement sur l’alimentation d’un cluster vide. Il utilise un plan de contrôle privé sans Run Command ni compte local. Il ne consulte pas l’état Terraform contesté. La vérification de la version des documents et des préconditions passe par Terraform dans Azure. La création utilise ARM en mode incrémental. Une garde indépendante surveille cet exercice sans renouvellement par le poste. Les [21 tests du pont vers Green](gitops/bridge/README.md) ont réussi dans la même tâche de validation des sources. Le pont n’a pas activé de Deployment réel.

Le [rejeu autonome dans ACR](evidence/aks-stop-review.json) a recalculé 487 s au niveau de l'opération ARM de création, environ 1 164 s entre la demande de déploiement et l'ordre d'arrêt, puis environ 100 s avant la confirmation ARM. Les dix contrôles de relecture ont réussi. L’instant de début de création et l’instant de début de l’état Succeeded restent distincts. Le premier redémarrage a son reçu distinct. La [qualification privée sur données synthétiques](evidence/private-tests.json) inclut 15 contrôles de l'inventaire et 15 du superviseur de disque, sans exécution Kubernetes.

## Ce qu'indique l'avancement

0/932 positions de terrain ont une mesure. Cette somme indique le nombre d'emplacements dans deux registres. Les contrôles et les pilotes n'ont pas la valeur d'un essai principal. Les [huit références OCI](ENVIRONMENT.lock.json), les [preuves de relecture](evidence/blue-preflight.json) et les [contrôles de stockage](STORAGE_AUDIT.md) sont indépendants des résultats sur le terrain.

Le [cas Blue-Green](INGRESSNIGHTMARE_FR.md), la [comparaison K1 à K4](KYVERNO_TRG_COMPARISON_FR.md) et les [limites du prototype](AUDIT_FAIBLESSES_FR.md) sont suivis séparément. La mesure d'horloge d'ACI donne 179 087 ns d'amplitude pour 481 lectures et 120 000 153 226 ns de durée. Elle ne qualifie aucun nœud AKS.

Un [refus de création en France Central](evidence/not-started.json) a précédé tout lancement du job d’inventaire. La région a déclaré 10 cœurs ACI utilisés sur une limite de 10. Les vérifications de sources publiques et de configuration ont été reportées sur ACR Tasks. Les [archives et reçus de retrait](retire/README.md) documentent la libération ultérieure du quota.

**Arrêt hors AKS prouvé sur ACI.** Le [reçu](evidence/stop-test.json) donne 19 min 36 s avant la demande et 16 s jusqu'à la confirmation, après trois contrôles sans arrêt. Le [relevé ARM](evidence/survey.json) de 23 h 39 min 10 s UTC affiche neuf tâches de préparation terminées, le dixième groupe arrêté, douze workflows désactivés et aucun cluster. Le test d’arrêt AKS reste à faire.

**Repli ACR Tasks vérifié.** [La tâche ddd](evidence/verification-acr.json) a exécuté 9 tests d’admission, 10 de lecture d’inventaire, 31 de vérification Kyverno et 9 de comptabilisation. Les trois modules Terraform sont valides et les listes de 16, 5 et 9 droits correspondent aux périmètres prévus. La revue d'admission non autorisante a renvoyé le refus attendu. Aucun kubeconfig ni droit de lancement n'a été transmis au build. Les deux premières tâches de ce repli, ddb et ddc, restent en échec. La première ne pouvait télécharger les archives et la deuxième attendait une identité managée absente en validation statique. La tâche ddd utilise des certificats racines dans une image épinglée, vérifie les empreintes des fournisseurs et réalise la validation sans identifiant cloud.

[État de puissance et devis](COST_AND_POWER.md) · [Résultats et verrous restants](RESULTATS_AKS_FR.md) · [Relecture](REJEU.md). Le premier essai Q1 est isolé du plan. Le contrôle par ACR ne remplace ni l’inventaire ARM privé, ni la vérification des permissions effectives, ni les pilotes.
