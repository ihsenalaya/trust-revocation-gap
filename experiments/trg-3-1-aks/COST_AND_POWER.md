# Coût et arrêt des ressources

## Pilotes TCP et coupure du calcul le 30 décembre 2026

Tous les horaires de ce tableau sont en UTC. Les durées incluent les transitions de gestion. La dépense réelle ne se déduit pas de ces intervalles.

| Tentative | Reprise demandée | Arrêt demandé | Arrêt confirmé | Temps écoulé |
|---|---|---|---|---|
| [P2A01](runs/p2a01-20261230/invalid.json) | 08 h 13 min 02 s | 08 h 22 min 20 s | 08 h 24 min 01 s | 659 s |
| [P2A02](runs/p2a02-20261230/azure.json) | 08 h 56 min 02 s | 09 h 07 min 57 s | 09 h 09 min 44 s | 822 s |
| [P2C01 et installation](runs/p2c01-20261230/azure.json) | 09 h 41 min 32 s | 09 h 56 min 02 s | 09 h 57 min 50 s | 978 s |
| [AP201](runs/ap201-20261230/azure.json) | 10 h 28 min 32 s | 10 h 41 min 27 s | 10 h 43 min 20 s | 888 s |
| [AP202](runs/ap202-20261230/azure.json) | 11 h 14 min 02 s | 11 h 26 min 59 s | 11 h 28 min 44 s | 882 s |

AP202 porte le cumul des cinq intervalles TCP à 4 229 s, transitions comprises. Le job a reçu les deux scellés puis demandé l'arrêt dans la seconde suivante. Le premier contrôle AP202 n'avait pas démarré le cluster. Une seule reprise du calcul pour les deux jobs. Aucune VM de commande, aucun groupe ACI.

AP201 a fermé après l'incident technique et la relecture des deux copies. Le pool et le cluster sont arrêtés. Les quatre intervalles TCP totalisent 3 347 secondes, transitions comprises. Il subsiste des frais possibles de stockage, réseau et registre. Aucune durée de conservation supplémentaire demandée.

P2C01 a réutilisé le même AKS et les deux nœuds du pool système. Les deux copies étaient vérifiées par l'orchestrateur à 09 h 56 min 01 s. L'API a accepté l'arrêt une seconde après ce contrôle. La garde indépendante a terminé ses 25 contrôles à 10 h 01 min 32 s. Les trois sessions TCP représentent 2 459 secondes, transitions comprises. Aucun calcul auxiliaire permanent. La relecture des deux copies s'est déroulée via Automation. Les deux attributions temporaires et la fédération de l'installateur ont été retirées. Les frais réels de cette session restent à rapprocher de la facturation différée.

La seconde tâche a retrouvé le même UID du cluster. Le dernier des deux reçus était disponible au contrôle de 09 h 07 min 56 s. L'arrêt a été demandé une seconde après ce contrôle. La lecture finale distingue le code de puissance Stopped de la fin de l'opération et vérifie aussi le pool. Aucun groupe de conteneurs ACI ni VM auxiliaire dans le groupe dédié. Les deux sessions totalisent 1 481 s entre appels de reprise et fins d’arrêt. Le rejeu des réponses utilise l’identité de lecture dans Azure Automation. Il ne maintient aucun nœud en fonctionnement. Les objets de stockage, disques et registre sont conservés et peuvent encore être facturés.

## Alimentation du 30 décembre, UTC

La [demande ARM](evidence/aks-create.json) a été reçue à 00 h 42 min 30 s. La [création](evidence/aks-ready.json) a abouti à 00 h 50 min 47 s. La garde indépendante a envoyé la demande d'arrêt à 01 h 01 min 54,826 s avec une seule réponse Accepted. La relecture a distingué l'affichage précoce Stopped pendant la transition de la [fin de l'opération](evidence/aks-stop.json) à 01 h 03 min 35 s. Les deux états de puissance du pool et du cluster sont Stopped, avec provisionnement Succeeded. Le workflow s'est terminé à 01 h 03 min 57 s. L'intervalle entre demande de déploiement et demande d'arrêt vaut 1 164,381 s. Cette durée inclut la création. Il ne s'agit pas de la durée facturée, ni de la durée après disponibilité des nœuds. Les instants proviennent des lectures de gestion, sans synchronisation scientifique.

Aucune VM de commande. Les ressources persistantes, notamment le registre, les disques managés, le stockage et le réseau géré, n'ont pas été effacées. Les montants des sections antérieures sont des relevés datés. Aucune nouvelle durée de conservation n’est imposée.

Les plafonds de campagne sont **75 USD, 72 h de calcul cumulé et 7 jours**, avec conservation privée de 30 jours. L’ancienne valeur de 30 EUR sert de point de revue. Les deux budgets ne s'additionnent pas. N'ajouter aucune heure à la fenêtre au motif qu’une tâche a échoué. Les coûts de rétention subsistent au-delà de la dernière mesure. Une suppression requiert une décision séparée.

## Point de contrôle de consommation

L'[inventaire ARM](evidence/survey.json) du 29 décembre 2026 à 23 h 39 min 10 s UTC contient uniquement les ressources du groupe autorisé. Les jobs ACI de préparation sont terminés, avec sept codes 0 et deux codes 3. Le dixième a été stoppé par la [garde de test](evidence/stop-test.json). Aucun AKS ni VM auxiliaire et aucun disque CSI de campagne. Douze workflows désactivés. Le groupe de calcul refusé par Azure n’a pas été créé.

| Ressource | Base de calcul à cette borne | Estimation partielle en USD |
|---|---|---:|
| ACI | 466 s en préparation, 1 192 s avec délai de confirmation inclus pour la perte de progression | 0,0264 |
| ACR Tasks | 12 tâches, 1 605 s à 2 vCPU y compris 4 échecs | 0,3210 |
| ACR Basic | Depuis 22 h 54 min 29 s, prorata du tarif journalier | 0,0052 |

Les durées sont issues du plan de contrôle. Les téléchargements initiaux ACI, transactions du stockage, actions Logic Apps, paiements minimaux, taxes et effets du contrat ne sont pas inclus. À la dernière demande de coût enregistré, aucune ligne n'était disponible. Un [budget Azure](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets) ne fournit pas un arrêt synchrone. Les estimations partielles du [calculateur](metering/README.md) ne peuvent produire aucune autorisation de dépense.

## Devis et dépenses résiduelles

Les tarifs de travail du 29 décembre 2026 viennent de l'[API publique de prix Azure](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices). Les quotas et restrictions sont propres à l’abonnement. West Europe est refusée par politique. Le choix reste France Central. Le D4as_v7 à 0,213 USD/h par nœud est moins cher que le D4s_v6 à 0,235 et le F4as_v6 à 0,321. Le F4s_v2 à 0,202 n'était pas éligible. Le couple retenu coûterait 0,426 USD/h, environ 0,3884 EUR/h au tarif régional EUR. Au maximum théorique des 72 h, 30,672 USD de nœuds, avant déduction du calcul préparatoire. Le plafond de durée est global.

Deux disques système de 64 Gio au tarif indicatif P6 de 12,3499 USD chacun par mois, un tampon Standard SSD E10 de 128 Gio à 10,56 ou E15 de 256 Gio à 21,12 et le registre à 0,1666 par jour nécessitent une provision même à l'arrêt. Deux copies de 50 Go à 0,0192 par Go sur 30 jours ajoutent 1,92 USD. L’IP de sortie, le répartiteur, DNS, métriques, transactions et transferts doivent être recalculés avant chaque tranche. Ces montants ne sont pas engagés pour les ressources absentes. Aucune durée de survie des preuves n’implique une suppression automatique.

## Contrôle externe

Un seul test d'inactivité a été effectué, sur ACI. Les [groupes terminés](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-stop-start) peuvent demeurer visibles. Le [quota ACI](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-resource-and-quota-limits) est propre à l'abonnement. L'API a encore répondu 10 StandardCores sur 10 après arrêt. À cette borne, aucun groupe supprimé. La garde AKS est désarmée tant qu'il n'y a pas de cible. Avant le premier allumage, armer le contrôleur, vérifier le bail, l’échéance absolue et les permissions, puis tester la perte de progression. Confirmer Stopped par l’API du cluster et attendre 30 minutes avant reprise conformément aux [recommandations AKS](https://learn.microsoft.com/en-us/azure/aks/start-stop-cluster). Une VM auxiliaire devrait être [désallouée](https://learn.microsoft.com/en-us/azure/virtual-machines/states-billing). Aucun arrêt direct de VMSS n'est prévu.
## Dernière vérification

La [tâche de vérification ddd](evidence/verification-acr.json) retrouve 0,352558 USD pour le sous-total au premier point de contrôle. Les 3 263 secondes de préparation comptent les tâches simultanées séparément. La tâche ddd a ensuite consommé 102 s sur deux vCPU, soit 0,0204 USD supplémentaires. Avec le registre jusqu’au [relevé de 23 h 42 min 05 s UTC](evidence/power.json), le sous-total indicatif atteint environ **0,3733 USD**, hors coûts annexes. Ce dernier relevé montre les treize tâches ACR terminées et confirme l'absence de calcul actif dans le groupe. L'état des dix groupes ACI est inchangé. Le plafond de 75 USD ne correspond donc pas à un solde certifié de 74,63 USD.

Les travaux y compris ceux en échec représentent environ 3 365 s cumulées. Le devis nominal de 61,55 h précède l’ajout des 34 positions Kyverno. La projection à 73,86 h avec 20 % de marge dépasse déjà les 72 h autorisées. Les mesures de calibration doivent guider l’admission de chaque lot. Aucun raccourcissement d’une fenêtre de mesure ni abandon d’un contrôle pour forcer le calendrier.

## Mise à jour après archivage

Les dix groupes de la première recette ont été archivés en double puis retirés sous accord explicite. Les [reçus d'archivage](evidence/archive-summary.json) conservent leurs identités et empreintes. Au 29 décembre à 23 h 52 min 05 s UTC, le [rejeu comptable](evidence/retirement-replay.json) conserve 3 365 secondes cumulées et estime 0,374452 USD pour le sous-ensemble suivi. L’inventaire vide après retrait ne réduit pas ce montant.

Les vérifications ACR suivantes, dde et ddf, ont pris respectivement 59 et 56 s à deux vCPU. Le [dernier relevé](evidence/power-after-inventory.json) porte le sous-total incluant le registre à environ 0,398 USD à 23 h 57 min 46 s UTC. L’archivage et les deux lectures privées ont utilisé des jobs Azure Automation à la demande sans planning permanent. Les minutes d’Automation, les opérations et la rétention des deux copies sont hors de ce sous-total. La dernière lecture Cost Management n’a renvoyé aucune ligne. Sans montant effectivement comptabilisé, la facture reste inconnue.

## Reprise du 30 décembre

Le [premier redémarrage](evidence/aks-restart-01.json) a commencé à 01 h 38 min 11 s UTC. Azure a confirmé le retour en service à 01 h 45 min 27 s. L’arrêt demandé à 01 h 52 min 29 s est confirmé à 01 h 54 min 15 s. Le temps écoulé entre les débuts de reprise et la confirmation de l’arrêt est de 964 s. La facture n’est pas déductible de cette durée seule. Le [lancement unique suivant](evidence/aks-cloud-arm.json) possède une échéance absolue séparée. Aucun autre cluster ou VM auxiliaire n’est nécessaire.
