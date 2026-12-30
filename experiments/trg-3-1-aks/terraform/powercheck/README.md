# Exercice indépendant de mise hors tension d’AKS

Le profil `power-only-v1` est une qualification d'infrastructure à usage unique. Il ne contient aucun Pod de recherche, application vulnérable, extension, manifeste de collecte, droit d’accès aux preuves ou autorisation de lancer un essai. Les 932 positions demeurent dans leurs propres plans. Ne jamais utiliser un exercice de mise hors tension comme reçu d’admission de ces plans.

## Séparation des autorités

Le [contrôle de campagne](../../evidence/gate-02.json) a refusé la création par le module complet. L’état Blob de Terraform a deux écrivains potentiels. Il n'est ni lu ni écrit ici. Terraform 1.14.6 vérifie dans ACR le contenu et les empreintes des deux documents déclaratifs, sans fournisseur cloud ni modification de ressource. La tâche ddr est liée à la révision [1b5d91a](https://github.com/ihsenalaya/trust-revocation-gap/commit/1b5d91abbda378a9b18e3b98f977259c26687a08). Le déploiement effectif est un déploiement ARM incrémental. Son état est celui du service de gestion Azure. Aucun `terraform apply` du module scientifique, aucune récupération de kubeconfig et aucun import du cluster dans le backend Blob. Le module complet ne doit pas être appliqué à cette cible avant rapprochement contrôlé de l’existant.

La [description ARM](empty.json) ne comporte que le réseau, son groupe de sécurité, l’identité du plan de contrôle, le rôle Network Contributor sur ce seul réseau et l’AKS. Elle impose à la création une API privée, aucune adresse publique sur les nœuds, Entra avec Azure RBAC, aucun compte local et aucun Run Command. Le groupe de nœuds est administré exclusivement par AKS. L'adresse de sortie du load balancer géré ne constitue pas un service applicatif. La qualification ne démontre ni l'absence de droits hérités ni le confinement d'un Pod.

La [garde](stop.json) possède une cible ARM fixe. Déclenchée une seule fois depuis ARM avant la création, elle ignore toute charge utile de déclenchement. Elle utilise l'identité d'arrêt existante. Son droit de lecture et d'arrêt porte sur le groupe du laboratoire, plus large que le seul cluster. Chaque appel du flux reste lié à la cible exacte et le POST exige de plus trois tags concordants. La garde vérifie toutes les cinq minutes, puis toutes les minutes à compter de l’échéance. Elle ne lit aucun bail modifiable dans le stockage. La perte de progression est simulée par l’absence de renouvellement. Le délai fixe est 17 minutes après armement, avec le premier contrôle éligible vers la vingtième minute. La demande peut précéder la fin de création. Le flux contrôle à nouveau l’état et réessaie si nécessaire dans la limite de 95 tours ou 2 h. Toute absence de confirmation demande l’arrêt de secours puis une relecture. Le mécanisme ne sert pas au redémarrage. Le seuil de 15 minutes sans activité doit être vérifié par rapport à la dernière commande de déploiement, séparément de la durée mesurée depuis la disponibilité des nœuds.

## Lecture et limites

Depuis la racine des sources AKS dans la session de gestion autorisée, uniquement pour une cible existante.

~~~powershell
./terraform/powercheck/control.ps1 -Action Observe
./terraform/powercheck/inventory.ps1
./terraform/powercheck/repetitions.ps1
~~~

Les étapes initiales ont été `Validate`, `Arm`, puis `Create` après relecture de l’exécution Logic Apps. Elles doivent refuser une cible ou un déploiement déjà présent. Ne jamais réémettre Create pour reprendre un essai. Le secours `./terraform/powercheck/control.ps1 -Action Stop` vérifie la propriété, puis appelle `az aks stop` si nécessaire et relit le résultat. La garde déclenche l'opération ARM [Managed Clusters Stop](https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/stop?view=rest-aks-2026-09-01). L'arrêt doit être observé par le plan de contrôle et la CLI. Les dates du client de gestion n'entrent dans aucune mesure de latence TRG.

La reprise impose une nouvelle garde armée, une tranche utile réellement prête et au moins 30 minutes depuis l'arrêt vérifié, conformément à la [documentation AKS](https://learn.microsoft.com/en-us/azure/aks/start-stop-cluster). Le cluster doit rester arrêté sans tranche admissible. Aucune opération de destruction n'est fournie.
