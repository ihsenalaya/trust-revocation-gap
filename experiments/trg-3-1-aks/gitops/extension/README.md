# Qualification de reprise et synchronisation privée

Cette étape reprend le seul AKS du laboratoire après l'exercice indépendant. L'objectif est de mesurer la reprise du plan de contrôle et de vérifier une synchronisation GitOps bornée. Aucun essai TRG n'est autorisé par cette étape. Il n'y a aucune image d'application à démarrer, aucun droit d'écriture sur les preuves attribué au cluster et aucune modification du contrôle d'admission. Aucun autre AKS, nœud ou groupe managé n'est ciblé.

## Sources et décisions

Les deux requêtes régionales du catalogue d’extensions ont répondu HTTP 404 InvalidResourceType. Le [catalogue attaché au cluster](https://learn.microsoft.com/en-us/rest/api/kubernetesconfiguration/extensiontypes/extension-types/cluster-list-versions?view=rest-kubernetesconfiguration-extensiontypes-2024-11-01-preview) a répondu 200. La [recette de lecture](check.ps1) exige l’absence d’extension préexistante et vérifie chaque lien de pagination. La version 1.26.7 apparaît une fois dans les 61 entrées du canal stable. L'absence d'exclusion déclarée pour un cluster géré ne garantit pas la réussite de l'installation.

Les modèles sont épinglés dans le [reçu Terraform](../../evidence/flux-release.json). L’extension [microsoft.flux](https://learn.microsoft.com/en-us/azure/aks/cluster-extensions) a une portée cluster. La séparation des locataires est explicitement activée. La [configuration Flux](https://learn.microsoft.com/en-us/azure/templates/microsoft.kubernetesconfiguration/fluxconfigurations) reste limitée au namespace trg-aks-system. Les seules sources applicatives autorisées sont [la référence du contrôleur](https://github.com/ihsenalaya/trust-revocation-gap/tree/5ff2ccaba543f5bccb449c998c53150da004fab8/experiments/trg-3-1-aks/gitops/manifests/controller) et [celle de Green](https://github.com/ihsenalaya/trust-revocation-gap/tree/5ff2ccaba543f5bccb449c998c53150da004fab8/experiments/trg-3-1-aks/gitops/manifests/green), au SHA fixe. Seules deux ConfigMap sont demandées, sans purge ni remplacement forcé. Le dépôt ne contient pas d’accès au registre. L’éventuelle conformité Flux ne démontre ni la présence de l’image dans ACR, ni sa signature, ni le déploiement d’un Pod. Ne pas installer en double les contrôleurs autonomes de gitops/render.py.

## Contrôle

La commande de consultation est sans effet de bord dans Azure.

~~~powershell
./gitops/extension/recover.ps1 -Action Status
~~~

La commande à effet réel, réservée à l'unique reprise de qualification, est `./gitops/extension/recover.ps1 -Action TestRecovery -Release ddw`. Elle exige notamment le succès du premier flux, l'état Stopped depuis au moins 30 minutes, la concordance de l'UID, du réseau et de l'image des nœuds, les empreintes des trois fichiers validés dans ACR et l'absence de session existante. Les déploiements sont incrémentaux. L'arrêt de secours est armé depuis Azure avant le démarrage, avec une date limite initiale non renouvelable. L'orchestrateur tente l'arrêt dès l'achèvement ou en cas d'erreur. Azure peut terminer une opération de gestion déjà engagée après la demande d'arrêt. Le niveau d'alimentation doit être relu.

Aucun rattrapage automatique de la campagne scientifique, aucune suppression d'objet. Un premier démarrage partiel doit être diagnostiqué en lecture seule. La reprise n'accorde aucun droit de gestion aux Pods de test. L’étude requiert encore une preuve de l’identité de l’écrivain sur chaque canal et une observation Kubernetes indépendante sur les deux nœuds.
