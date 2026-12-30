# Q1 signé sur AKS · orchestration privée
     
La première [reprise](../../evidence/aks-restart-01.json) a ramené les deux nœuds en service en 436 s. Le dépôt de la demande Flux a réussi, mais la boucle de gestion a terminé son attente avant la fin de la fenêtre déjà reconnue par la garde. Le cluster a été arrêté à 01 h 54 min 15 s UTC. Ni la configuration GitOps Q1 ni une tentative de mesure n’avaient été créées. Ce refus technique ne renseigne pas sur l’efficacité de TRG.

La phase suivante conserve le [protocole signé](../PROTOCOL.md), le digest ACR et les [objets au SHA déployable](https://github.com/ihsenalaya/trust-revocation-gap/tree/41e02950117a1a20d9262d3f2f96725760519d2d/experiments/trg-3-1-aks/first). Seul l’enchaînement de la reprise change. [Reçu du déclencheur](../../evidence/aks-cloud-arm.json).

- [setup.ps1](setup.ps1) crée un compte Automation de laboratoire distinct sans authentification locale ni accès réseau public. L’identité de gestion peut lire, démarrer et arrêter le seul cluster, lire son extension et gérer une configuration Flux au sein du cluster. Le rôle ne comprend ni lecture des identifiants Kubernetes, ni opération d’effacement. L’écriture de configuration est un pouvoir de déploiement sensible. Le périmètre de confiance reste celui du laboratoire.
- [submit.ps1](submit.ps1) contrôle le rendu Azure, l’inventaire et les deux conteneurs privés, publie le runbook puis compare sa relecture octet par octet. La source publique omet les paramètres de l’abonnement. La liaison de la tâche planifiée est à usage unique. L’identité peut lire les deux conteneurs synthétiques, sans droit de production ajouté. Elle peut consulter la garde, pas la réarmer.
- [session.py](session.py) démarre le calcul uniquement sur la cible attendue, avec le workflow déjà en cours et les deux emplacements d’essai libres. La progression du démarrage est comptée une seule fois à partir du constat extérieur. Une fenêtre inférieure à sept minutes interdit d’ouvrir l’essai. La préqualification temporelle reste obligatoire dans les quatre processus. L’action attend le verdict REVOKED du code de décision 3.1. Une issue scientifique défavorable reste définitive.
- [guard.json](guard.json) lit l’état ARM au plus toutes les minutes hors latence du service. L’échéance est commune avec le runbook. La garde indépendante reste limitée à l’arrêt d’AKS et ne lance jamais une expérience. Le démarrage et le premier ordre d’arrêt étant asynchrones, le rapport distingue demande et confirmation. Pas de suppression du cluster, du stockage ni de l’extension.

## Deuxième fenêtre et correction de déploiement

[Retour du runbook v2](../../evidence/aks-restart-02.json). Azure Automation a déclenché la reprise, observé les deux nœuds, puis demandé l’arrêt sans soumettre le pilote. Le délai résiduel était insuffisant pour la mesure. Le statut global de l’extension était toujours Creating tandis que son rapport interne indiquait InstallationFailed et une absence de statut dans la ressource locale. À 02 h 38 UTC, les six contrôleurs de livraison étaient simultanément disponibles d’après Azure Monitor. Leur disponibilité ne démontre ni une synchronisation réussie, ni le démarrage du pilote. La piste d’identité de Pods décrite dans le [guide Microsoft](https://learn.microsoft.com/en-us/azure/azure-arc/kubernetes/extensions-troubleshooting) n’est pas établie sur cet AKS, où cette ancienne fonctionnalité est inactive.

L’[identité de livraison](stage.ps1) dans le namespace séparé trg-aks-system ne contient que deux ConfigMaps. Elle a été demandée une fois sur la cible arrêtée. Aucune charge n’est placée par ce modèle. La version v3 n’a pas été activée. La source a été corrigée avant armement et la relecture a refusé la différence de contenu. La version v4 conserve la même cible, les mêmes sondes et la même décision que v2. Le SHA du pilote ne change pas. Elle demande une synchronisation au SHA unique sur un cluster redémarré dont les six composants de livraison ont ensemble une mesure de disponibilité récente, postérieure au redémarrage. Elle conserve le statut global, y compris les divergences du plan de gestion. Un état terminal de l’extension interdit de soumettre le pilote. Une version divergente, la présence d’un journal ou une configuration étrangère interdisent également le départ. La soumission GitOps se distingue de la validation, qui exige l’acquisition et sa relecture.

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

## Reprise après le délai de réponse de l’agent

Azure a finalement déclaré l’extension en échec. La [redemande identique](reconcile.ps1) sur la cible arrêtée a reçu un refus du fournisseur. [Avant le démarrage de la tâche](../../evidence/aks-cloud-recovery.json), le [correctif](on-ready.ps1) n’a modifié que la phase de récupération et conservé les paramètres de l’orchestration privée. En cas de Failed à l’ouverture, l’écriture d’extension est limitée à la seule ressource trg31-flux avec son nom, sa version, sa portée et ses paramètres inchangés. Une fois AKS disponible, une seule requête est autorisée. Un refus ou un échec persistant pendant 120 s entraîne l’arrêt sans soumission. Aucun accès aux justificatifs Kubernetes, aucune installation parallèle de Flux et aucune modification de Cilium. Les métriques de disponibilité sont des préconditions de livraison. Elles ne servent jamais de verdict expérimental.

## Quatrième reprise prévue après trois fenêtres sans soumission

Le [troisième démarrage](../../evidence/aks-restart-03.json) a abouti. Dans le [lanceur précédent](https://github.com/ihsenalaya/trust-revocation-gap/blob/588e767f425dd0013830c1b6e46453319a9705e1/experiments/trg-3-1-aks/first/cloud/session.py), la fonction de lecture des six métriques était définie mais jamais appelée. La condition de soumission exigeait uniquement l'état Succeeded du fournisseur en plus des autres contrôles. L’état Creating n’a pas satisfait cette condition. La trace indépendante confirme l'indisponibilité du contrôleur de sources pendant les cinq minutes observées. Aucune soumission, aucune décision expérimentale.

Le [lanceur v5](session.py) vérifie explicitement les six mesures à une même minute après la demande de mise à jour, en plus de la version épinglée, de la propriété et du statut non terminal d'échec. Les lectures anciennes de plus de 210 s sont refusées. Le rôle d'écriture de l'extension est limité à la même ressource. L'état ARM intermédiaire est conservé si la disponibilité des six contrôleurs est attestée. Un échec terminal ou un défaut d'identité ne permet aucune soumission. Le [paramétrage documenté par Microsoft](https://learn.microsoft.com/en-us/azure/azure-arc/kubernetes/tutorial-use-gitops-flux2?tabs=azure-cli) réserve 300 Mio et plafonne à 4 Gio le seul source-controller. L'arborescence Git au SHA cible compte 9 695 entrées et 1 528 208 160 octets logiques avec répétitions. Ni la consommation en mémoire ni une fin pour dépassement mémoire n’ont été observées. Le [déclenchement unique](../../evidence/aks-cloud-capacity.json) teste une correction de livraison. Il n'y a pas de nouveau dénominateur, aucun seuil du protocole n'est changé.

## Sortie du conflit Azure

La [quatrième fenêtre](../../evidence/aks-restart-04.json) n’a pas modifié le plafond du contrôleur. La [demande ciblée](recover-source.ps1) sur l’opération datant de plus de 45 minutes a reçu le code 409. Le journal Azure signale un conflit d’opérations. Le seul instant où les six mesures étaient favorables est suivi d'un retour à zéro du contrôleur de sources. Le lanceur n'a pas soumis la charge. L’arrêt du cluster a abouti avant le retour de l’extension à un état terminal en échec.

La [session v6](../../evidence/aks-cloud-after-conflict.json) refuse de redémarrer si cette opération est encore en cours à l'enregistrement ou au départ. Le rôle, la charge et les critères de Q1 sont identiques. La lecture indépendante suivante utilise le même programme Azure, avec une sélection temporelle distincte.

~~~powershell
./first/cloud/status.ps1
./first/review/audit.ps1 -Action Receipt -Second
./first/review/audit.ps1 -Action Read -Second
~~~

## Lecteur v8 et source OCI

Les versions v7 et v8 ne changent aucune ressource d'extension. La [source OCI](../bundle/README.md) livrée par Flux est [conforme sur les deux canaux](../../evidence/aks-restart-06.json). Dans v7, l'appel à re.sub oubliait le remplacement vide, d'où TypeError avant l’envoi de Q1. Le [lecteur v8](session.py) vérifie la suppression du suffixe de Pod, puis relit la vraie fenêtre Azure Monitor de 05 h 45 à 05 h 54 UTC. Il exige que les six rôles soient reconnus. Cette lecture retourne toujours faux pour l'admission. La soumission exige ensuite la disponibilité commune sur des relevés frais de la fenêtre en cours et l'identité de la source.

~~~powershell
./first/cloud/status.ps1
./first/review/audit.ps1 -Action Receipt -Live
./first/review/audit.ps1 -Action Read -Live
~~~

Les versions précédentes, leurs causes d’arrêt et horaires restent identifiables dans Git. Ne pas réarmer une tâche passée.

## Livraison v9 en deux étapes

Le refus de validation des Pods est conservé dans le [relevé 07](../../evidence/aks-restart-07.json). Le paquet dd16 sépare les deux ServiceAccounts et les treize autres objets. Leur concaténation est vérifiée par empreinte avant publication dans ACR. Le PVC reste dans le même lot que le collecteur. Le [schéma Microsoft](https://learn.microsoft.com/en-us/azure/templates/microsoft.kubernetesconfiguration/2025-04-01/fluxconfigurations) décrit la dépendance de bench envers accounts. Les substitutions de bench et les règles de mesure restent inchangées.

La tâche est liée à la ressource Flux préexistante, par son identifiant, sa date de création, son périmètre et le digest de sa source. Le GET individuel permet de lire la condition de refus, absente de la réponse agrégée. La tâche vérifie séparément le canal témoin dd15 et la mise à jour dd16. Elle refuse un journal déjà ouvert et ne soumet qu’une mise à jour en place. Le lecteur Azure indépendant reste inchangé.

~~~powershell
./first/cloud/status.ps1
./first/review/audit.ps1 -Action Receipt -Split
./first/review/audit.ps1 -Action Read -Split
~~~
