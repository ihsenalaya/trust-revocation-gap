# Arrêt AKS indépendant du cluster

Le module ajoute une surveillance ponctuelle et un secours à échéance fixe, exécutés dans Azure Automation. Après planification, le poste de contrôle peut être éteint. Aucun code de cette garde ne dépend d'un Pod, de kubectl, du déploiement TRG ou du trafic étudié. Ces sources ne constituent ni une installation ni une preuve de fonctionnement sur AKS.

## Portée et compatibilité

La seule cible est `aks-trg31-19d3b7b` dans `rg-trg31aks-19d3b7b-261229`, France Central, abonnement FHIR épinglé par le canal d'administration. Les valeurs d'identité de la session restent privées. La garde de chaque tranche dispose uniquement des chemins suivants.

| Identité | Opération | Objet |
|---|---|---|
| `uai-trg31-stop` | GET ARM | ID exact du cluster |
| même identité | POST ARM | ce seul ID suivi de `/stop` |
| même identité, surveillance principale | GET Blob | `state/watchdog.json` sur le premier compte de la campagne |

Aucune écriture du bail, attribution de rôle, lecture d'autres preuves, action sur un pool ou VMSS, commande dans le cluster, création, démarrage ou suppression d'AKS. Le compte Automation dédié `aa-trg31-stop-19d3b7b` n'utilise que l'identité managée d'arrêt. L'installateur refuse un compte préexistant d'une autre identité. Il n'emploie pas le compte d'archivage.

L'ancienne Logic App `trg31-safe-stop` est conservée à l'identique. `control/admit.py` et `control/facts.py` vérifient sa définition. Cette nouvelle garde ne remplace aucune condition d'admission. L'ancien modèle vérifie l'ID et la campagne au premier GET. Il ne vérifie pas le propriétaire et l'UID à chaque lecture, ni l'intégrité du progrès entre lectures. Sa récurrence de cinq minutes dépasse le bail en calcul de 120 s. Sa boucle peut soumettre une demande pendant le déploiement puis rencontrer un conflit. Il peut aussi demander un arrêt avant la fin de la temporisation de cette nouvelle garde. Avant toute tranche, contrôler ses paramètres, examiner séparément la portée effective des deux contrôles et les risques de concurrence. Les rôles sur le groupe proposés dans `infra/prepare-identity.ps1` ne prouvent pas la portée par cluster exigée par `control/admit.py`. Aucune permission n'est étendue ici.

## Examen et recette logicielle dans Azure

Dans un conteneur de vérification Azure sur Python 3.10, depuis la racine des sources AKS.

```sh
python3 -I -B -S power/test_watch.py -v
```

`evaluate(config, état, date, code_ARM, corps_ARM, bail, retry, horloge_fiable)` est une transition pure. `submitted` enregistre une tentative distincte. `run` reçoit un adaptateur, une horloge et une fonction de journalisation. Les tests emploient du temps simulé sans sommeil, gestionnaire d'identité, socket ni appel cloud. Ils exercent notamment l'absence préalable, la dérive de propriétaire ou d'UID, le démarrage, les baux périmés et les faux progrès, les réponses perdues, 401/403/409/429/5xx, les délais de reprise, les deux confirmations et le secours. Le code vierge de `watch.py` contient un repère non décodable et ne peut pas s'armer seul.

## Préparation et installation réservées au canal administrateur

1. Vérifier la révision du code, les contrôles d'identité, les droits exclusifs, les rôles hérités, la disponibilité des deux comptes, le registre à deux copies et les dépenses avant l'intervention. Faire approuver un instant de coupure et une réserve couvrant les deux runbooks simultanés, les API, le démarrage, le retrait et les retards possibles. Les plafonds cumulés sont indépendants du minuteur. La garde ne les recalcule pas. Ne jamais prolonger artificiellement le compteur du bail.
2. Préparer l'empreinte de `watch.py` sur les octets approuvés et celle du bail initial canonique issu de `storage/orchestrate.py`, après audit de la tête sur A et B. Tous les SHA-256 sont en minuscules. Le bail initial doit rester inchangé jusqu'à lecture par le runbook principal. Son échéance doit permettre cette lecture et au moins 20 s de marge. Planifier sur le bail au repos de 600 s. Un bail occupé de 120 s ne peut pas couvrir l'attente initiale des deux planifications. Un glissement de planning qui consomme la marge impose de renoncer au démarrage.
3. Depuis la session PowerShell 7.3+ de contrôle Azure CLI déjà ouverte, charger le contexte `infra/control.ps1` si nécessaire. `power/install.ps1` reprend `$hdr`, `Assert-LabGroup`, `Invoke-LabArm` et `New-TrgGuid`. Aucun jeton utilisateur ne passe dans le contenu, le paramétrage ou les sorties des tâches. La commande suivante utilise les variables privées préalablement contrôlées. Sans `-Install`, seules les vérifications préalables sont demandées.

```powershell
$interval = @{
    Batch             = $uniqueBatch
    ArmedAt           = $scheduledUtc
    ProvisioningUntil = $startupLimitUtc
    StopAt            = $cutoffUtc
    SourceSha256      = $approvedSourceHash
    InitialSha256     = $approvedLeaseHash
    StartCount        = $approvedProgress
    Allowance         = $approvedUnitCount
    ClusterUidSha256  = $approvedUidHash
}
./power/install.ps1 @interval
# Après approbation administrative seulement
./power/install.ps1 @interval -Install
```

Le nom de tranche utilise `p` suivi de six chiffres et doit être neuf. Pour une première création seulement, remplacer `ClusterUidSha256` par `ExpectCreation = $true`. La garde doit alors observer une réponse ARM 404 avant toute création. L'UID d'une cible déjà inventoriée est l'empreinte de `properties.resourceUID` en minuscules selon `qualification/aks.py`. La prise de référence après 404 exige un créateur unique autorisé et un inventaire de groupe contrôlé. La vérification avant une action ne peut rendre atomiques le GET et le POST.

Les trois instants sont des chaînes UTC à la seconde, terminées par Z. L'armement doit être situé entre 390 et 540 s après le contrôle initial. Les deux déclenchements sont ponctuels `OneTime`, sans récurrence subhoraire. L'installateur publie et relit les deux brouillons avant liaison des horaires, puis lie le secours avant la surveillance. Le contenu est injecté sous forme de JSON privé encodé en base64, sans secret. La base64 n'apporte aucune confidentialité. Limiter l'accès aux administrateurs validés. L'installation ne remet jamais une tâche en file. Sur erreur partielle, contrôler les objets déjà créés, suspendre toute mise en service et ne pas réutiliser le numéro. Aucun effacement automatique.

**La réponse de l'installateur porte toujours `activationVerified=false`.** Un reçu de planification ne suffit pas. Le gestionnaire Azure doit constater le démarrage effectif des deux jobs et les deux événements `TRG_POWER READY` cohérents, y compris cible, empreinte initiale, échéance et mode. Seul le principal vérifie le bail. Le secours recopie la référence fixe de configuration. L'absence de flux d'Automation consultable à temps, un refus d'identité ou une dérive de l'heure bloque le démarrage. Aucun contournement de ce contrôle n'est fourni. Démarrer ou créer uniquement après la décision d'admission normale encore valable. Un créateur en retard ne doit plus intervenir après la borne de démarrage.

## Couverture et limites

- La temporisation de création ou de démarrage est fixée avant activation, au plus 900 s depuis l'armement, toujours dans la tranche. Sur une création autorisée, une absence d'UID sous `Creating` peut être attendue après vérification des autres marqueurs. Aucune action sans UID. À chaque GET, le nom, l'ID complet, le type, les trois tags de propriété, la région, le groupe des nœuds, l'identité du plan de contrôle et l'UID sont recoupés. Une perte de preuve pendant la création est mémorisée. Dès que la cible devient gouvernable, une décision d'arrêt mémorisée est irréversible.
- `StopAt` est la date de demande d'arrêt au plus tard dans le scénario nominal. Le logiciel vérifie un maximum de deux heures par tranche. Il réserve dix minutes de suivi avant le plafond absolu du 5 janvier 2027 à 22 h UTC. Avec ce suivi, l'horizon par tâche est de 130 minutes, sous un budget d'exécution de trois heures. Les retards de la plateforme, la latence des requêtes en cours et les indisponibilités ARM peuvent empêcher l'arrêt dans les délais. Prévoir une marge supplémentaire avant la date financière ou opérationnelle. Pour une durée supérieure, prévoir plusieurs tranches séparées et réadmises après arrêt prouvé, pause de 30 minutes avant reprise et recalcul du temps et de la dépense. Aucune relève automatique ou nouvelle autorisation.
- La garde principale sonde en principe toutes les 15 s. `progressUTC` n'est jamais avancé par un heartbeat. Sont contrôlés le schéma du plan initial de 898 unités, l'empreinte initiale, le numéro de séquence, la tête, l'époque, le titulaire, l'essai actif et les bornes de bail de 120 ou 600 s. Une nouvelle unité exige l'observation préalable de son activité puis la disparition de celle-ci et une progression de un dans la même époque. Une unité si rapide que la prise d'activité est manquée engendre un arrêt conservateur. L'agent ne lit pas les historiques A et B. Les heures et identifiants du registre sont des assertions du producteur autorisé, à vérifier séparément par rejeu. Les 34 positions Kyverno séparées ne sont pas ajoutées au registre initial.
- `Allowance` de 1 à 3 arrête la tranche à la clôture du nombre prévu d'unités. Zéro réserve le cas sans progression scientifique, par exemple un exercice de panne. Sans activité renouvelée, le bail expiré impose l'arrêt avant même le seuil de 15 minutes. Un vrai test de perte de progrès maintient le bail via des heartbeats valides, sans avancer le compteur. Une perte de lecture, un bail contradictoire, une horloge incertaine ou un signal explicite peuvent déclencher l'arrêt plus tôt. Le secours n'a besoin d'aucun Blob et interrompt à la date fixe même si la surveillance principale a disparu. Le compte Automation, le fournisseur ARM et l'identité restent des dépendances communes.
- Un GET frais de la cible précède chaque tentative. Les erreurs 401, 408, 409, 429 et 5xx donnent lieu à un nombre limité de relectures et au respect du délai `Retry-After`. En cas de conflit, un état `Stopping` conduit à attendre, sans nouvelle soumission. Le plafond est de quatre tentatives par invocation. Une réponse perdue impose une relecture. Une autorisation refusée ne donne jamais lieu à une élévation de privilèges. Une réponse 202 ou un 404 ne confirme rien. Deux observations `Stopped` et `Succeeded` de même UID espacées d'au moins cinq secondes sont exigées. Une nouvelle date absolue, un changement d'UID ou une réponse tardive ne sont jamais traités comme une nouvelle tranche.
- L'adaptateur emploie le point de terminaison d'identité local fourni par Automation, sélectionne explicitement le client UAI et contrôle les revendications d'identité attendues. ARM et Blob restent les autorités de vérification des jetons. Aucun suivi de redirection ni d'URL asynchrone arbitraire. Le format du jeton, l'accès effectif à la région et les capacités du runtime doivent être vérifiés avant mise en service. Les journaux n'exposent aucune valeur de jeton ou d'ID brut.

Pour la recette `control/admit.py`, l'objet `qualification` de la ligne terminale existe seulement après une activité observée, une vraie perte de progrès, un premier POST acquitté entre 900 et 1 200 s et la seconde confirmation au plus 300 s après cette demande. Vérifier la chronologie et les journaux d'activité ARM, y compris les demandes concurrentes de l'ancienne Logic App, avant de déposer un reçu d'arrêt. La confirmation d'un arrêt ne prouve pas quelle demande en est la cause. Les émissions Python et les tests en mémoire ne remplacent pas cette épreuve.

En cas d'erreur terminale ou d'absence de confirmation, geler toute nouvelle charge et tout démarrage, remonter l'incident au gestionnaire Azure externe et relire le seul AKS par ARM avec vérification du propriétaire. Ne pas traiter la disparition d'une tâche, d'un Pod ou de l'endpoint réseau comme une preuve d'arrêt. Ne jamais agir directement sur le VMSS. L'arrêt du contrôle n'annule ni la rétention des preuves ni les dépenses résiduelles.
