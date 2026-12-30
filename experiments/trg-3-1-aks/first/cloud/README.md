# Q1 signé sur AKS · orchestration privée
     
La première [reprise](../../evidence/aks-restart-01.json) a ramené les deux nœuds en service en 436 s. Le dépôt de la demande Flux a réussi, mais la boucle de gestion a terminé son attente avant la fin de la fenêtre déjà reconnue par la garde. Le cluster a été arrêté à 01 h 54 min 15 s UTC. Ni la configuration GitOps Q1 ni une tentative de mesure n’avaient été créées. Ce refus technique ne renseigne pas sur l’efficacité de TRG.

La phase suivante conserve le [protocole signé](../PROTOCOL.md), le digest ACR et les [objets au SHA déployable](https://github.com/ihsenalaya/trust-revocation-gap/tree/41e02950117a1a20d9262d3f2f96725760519d2d/experiments/trg-3-1-aks/first). Seul l’enchaînement de la reprise change. [Reçu du déclencheur](../../evidence/aks-cloud-arm.json).

- [setup.ps1](setup.ps1) crée un compte Automation de laboratoire distinct sans authentification locale ni accès réseau public. L’identité de gestion peut lire, démarrer et arrêter le seul cluster, lire son extension et gérer une configuration Flux au sein du cluster. Le rôle ne comprend ni lecture des identifiants Kubernetes, ni opération d’effacement. L’écriture de configuration est un pouvoir de déploiement sensible. Le périmètre de confiance reste celui du laboratoire.
- [submit.ps1](submit.ps1) contrôle le rendu Azure, l’inventaire et les deux conteneurs privés, publie le runbook puis compare sa relecture octet par octet. La source publique omet les paramètres de l’abonnement. La liaison de la tâche planifiée est à usage unique. L’identité peut lire les deux conteneurs synthétiques, sans droit de production ajouté. Elle peut consulter la garde, pas la réarmer.
- [session.py](session.py) démarre le calcul uniquement sur la cible attendue, avec le workflow déjà en cours et les deux emplacements d’essai libres. La progression du démarrage est comptée une seule fois à partir du constat extérieur. Une fenêtre inférieure à sept minutes interdit d’ouvrir l’essai. La préqualification temporelle reste obligatoire dans les quatre processus. L’action attend le verdict REVOKED du code de décision 3.1. Une issue scientifique défavorable reste définitive.
- [guard.json](guard.json) lit l’état ARM au plus toutes les minutes hors latence du service. L’échéance est commune avec le runbook. La garde indépendante reste limitée à l’arrêt d’AKS et ne lance jamais une expérience. Le démarrage et le premier ordre d’arrêt étant asynchrones, le rapport distingue demande et confirmation. Pas de suppression du cluster, du stockage ni de l’extension.

## Consultation

Depuis le dossier AKS, avec une session de gestion FHIR autorisée, la commande suivante est en lecture seule.

~~~powershell
./first/cloud/status.ps1
~~~

La séquence de création utilisée pour cette identité temporelle est archivée ci-dessous. Elle n’est pas à rejouer. Un futur essai exige une nouvelle identité, des préfixes vides, une garde et des délais adaptés avant admission. Ne jamais écraser une ouverture ou réutiliser le PVC d’une tentative déjà engagée.

~~~powershell
./first/cloud/setup.ps1 -Apply
./first/cloud/submit.ps1 -Action Publish
./first/cloud/submit.ps1 -Action Arm
~~~

L’[intervalle conseillé après l’arrêt AKS](https://learn.microsoft.com/en-us/azure/aks/start-stop-cluster) est de 15 à 30 minutes. Le banc garde 30 minutes. La [planification](https://learn.microsoft.com/en-us/azure/automation/shared-resources/schedules) ne prolonge pas l’échéance en cas de retard. Toute incertitude sur le journal interdit une deuxième collecte.
