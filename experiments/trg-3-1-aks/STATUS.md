# TRG 3.1 sur AKS · Feuille de route

Point de contrôle du 29 décembre 2026 à 23 h 06 UTC. **Aucune mesure scientifique sur AKS.** Groupe expérimental isolé en France Central. Le périmètre historique reste intact. Les chiffres ci-dessous décrivent une file, jamais un taux agrégé d'efficacité. [Couverture par version](coverage.csv) · [Recettes Azure](evidence/azure-jobs.json) · [Contrôle des deux copies](evidence/preflight.json).

| Étape | Observation | Condition suivante |
|---|---|---|
| Infrastructure | 19 imports Terraform sans mutation, deuxième plan sans changement | Arrêt indépendant et autorisation de tranche |
| Sauvegarde | Deux conteneurs GPv2, restauration synthétique depuis B | Test CSI sur disque monté, capacité et redimensionnement |
| Prototype | Contrôleur multi-artefacts construit dans ACR, 32 tests | Admission, agent et observations sur deux nœuds |
| GitOps | Sept tests et rendu de deux canaux Flux | Réconciliation réelle, gel pendant les mesures |
| Admission | Trois décisions de la CLI Kyverno sur des fixtures | Signature Cosign, politiques déployées, refus attribués |
| Cluster | Aucun créé | Contrôler le coût et simuler la disparition de l’orchestrateur avant l’acquisition |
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
