# TRG 3.1 sur AKS · Feuille de route

Point de contrôle du 29 décembre 2026 à 23 h 57 UTC. **Aucune mesure scientifique sur AKS.** Groupe expérimental isolé en France Central. Le périmètre historique reste intact. Les chiffres ci-dessous décrivent une file, jamais un taux agrégé d'efficacité. [Couverture par version](coverage.csv) · [Recettes Azure](evidence/azure-jobs.json) · [Contrôle des deux copies](evidence/preflight.json).

| Étape | Observation | Condition suivante |
|---|---|---|
| Infrastructure | 19 imports de fondation et 1 de garde Terraform sans mutation, deuxième plan sans changement | Arrêt indépendant et autorisation de tranche |
| Sauvegarde | Deux conteneurs GPv2, restauration synthétique depuis B | Test CSI sur disque monté, capacité et redimensionnement |
| Prototype | Huit images construites et relues, dont le contrôleur multi-artefacts, 32 tests | Admission, agent et observations sur deux nœuds |
| GitOps | Sept tests et rendu de deux canaux Flux | Réconciliation réelle, gel pendant les mesures |
| Admission | Trois décisions de la CLI Kyverno sur des fixtures | Signature Cosign, politiques déployées, refus attribués |
| Cluster | Aucun créé | Tester l’arrêt réel et la reprise avant toute acquisition |
| Expériences | Plan relu dans Azure, armement interdit | Qualifications indépendantes par voie |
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

## État actuel des prérequis

| Propriété vérifiée | Résultat | Ce qui reste à observer |
|---|---|---|
| Groupes de préparation archivés puis retirés | [10/10](evidence/retired.json) | Aucune suppression supplémentaire prévue |
| Quota ACI régional | [0/10 cœurs utilisés](evidence/archive-summary.json) | Vérifier le quota VM séparément avant création |
| Images construites et relues | 8/8 | Signatures et exécution sur les nœuds |
| Inventaire de gestion Azure dans le groupe | [15/15 lectures vérifiées](evidence/arm-read-02.json) après un premier écart de chemin du rôle | Contrôles de création et de coût, droits effectifs et arrêt armé |
| Contrôle indépendant d'inactivité | 1/1 sur ACI | 0/1 exercice d'arrêt et reprise AKS |
| Terrain AKS | 0/932 positions | Première qualification du cluster, disque, capteurs puis pilotes |

Le [dernier relevé ARM](evidence/power-after-inventory.json) ne contient aucun groupe ACI, aucun cluster et aucun workflow actif. Les quinze tâches ACR ont toutes atteint un état terminal. Les échecs de préparation restent documentés. Les [deux inventaires](retire/review-inventory.ps1) ont été relus et contrôlés sur les deux comptes. Les 15 lectures ne constituent pas les 20 contrôles d’admission du calcul. Le refus de tâche lié au quota est levé. Le poste utilisateur n'héberge aucun résultat privé.

## Ce qu'indique l'avancement

0/932 positions de terrain ont une mesure. Cette somme indique le nombre d'emplacements dans deux registres. Les contrôles et les pilotes n'ont pas la valeur d'un essai principal. Les [huit références OCI](ENVIRONMENT.lock.json), les [preuves de relecture](evidence/blue-preflight.json) et les [contrôles de stockage](STORAGE_AUDIT.md) sont indépendants des résultats sur le terrain.

Le [cas Blue-Green](INGRESSNIGHTMARE_FR.md), la [comparaison K1 à K4](KYVERNO_TRG_COMPARISON_FR.md) et les [limites du prototype](AUDIT_FAIBLESSES_FR.md) sont suivis séparément. La mesure d'horloge d'ACI donne 179 087 ns d'amplitude pour 481 lectures et 120 000 153 226 ns de durée. Elle ne qualifie aucun nœud AKS.

Un [refus de création en France Central](evidence/not-started.json) a précédé tout lancement du job d’inventaire. La région a déclaré 10 cœurs ACI utilisés sur une limite de 10. Les vérifications de sources publiques et de configuration ont été reportées sur ACR Tasks. Les [archives et reçus de retrait](retire/README.md) documentent la libération ultérieure du quota.

**Arrêt hors AKS prouvé sur ACI.** Le [reçu](evidence/stop-test.json) donne 19 min 36 s avant la demande et 16 s jusqu'à la confirmation, après trois contrôles sans arrêt. Le [relevé ARM](evidence/survey.json) de 23 h 39 min 10 s UTC affiche neuf tâches de préparation terminées, le dixième groupe arrêté, douze workflows désactivés et aucun cluster. Le test d’arrêt AKS reste à faire.

**Repli ACR Tasks vérifié.** [La tâche ddd](evidence/verification-acr.json) a exécuté 9 tests d’admission, 10 de lecture d’inventaire, 31 de vérification Kyverno et 9 de comptabilisation. Les trois modules Terraform sont valides et les listes de 16, 5 et 9 droits correspondent aux périmètres prévus. La revue d'admission non autorisante a renvoyé le refus attendu. Aucun kubeconfig ni droit de lancement n'a été transmis au build. Les deux premières tâches de ce repli, ddb et ddc, restent en échec. La première ne pouvait télécharger les archives et la deuxième attendait une identité managée absente en validation statique. La tâche ddd utilise des certificats racines dans une image épinglée, vérifie les empreintes des fournisseurs et réalise la validation sans identifiant cloud.

[État de puissance et devis](COST_AND_POWER.md) · [Résultats et verrous restants](RESULTATS_AKS_FR.md) · [Relecture](REJEU.md). Aucune durée de terrain observée. Le contrôle par ACR ne remplace ni l’inventaire ARM privé, ni la vérification des permissions effectives, ni les pilotes.
