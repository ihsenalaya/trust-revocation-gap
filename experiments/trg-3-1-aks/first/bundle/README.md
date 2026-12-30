# Livraison Q1 depuis le registre privé

Les [reprises 4](../../evidence/aks-restart-04.json) et [5](../../evidence/aks-restart-05.json) ont conservé le code HTTP 409. Après la cinquième, les deux nœuds sont arrêtés, le journal reste vide et la demande de changement mémoire est abandonnée. La cause mémoire n'est pas établie.

[ACR Tasks](../../evidence/aks-cloud-oci.json) a assemblé dans Azure une seule couche compressée à partir du dépôt Git. Une [liste de douze SHA-256](input.sha256) rattache huit fichiers à la révision 41e02950117a1a20d9262d3f2f96725760519d2d et quatre fichiers à 5ff2ccaba543f5bccb449c998c53150da004fab8. Ils sont restés identiques dans la [révision de construction](https://github.com/ihsenalaya/trust-revocation-gap/commit/430e4ec49ec890a5f1b16d03484318295988fc6e). Les octets logiques de la sélection totalisent 76 265. Il s’agit d'une source de configuration sans point d'entrée de conteneur. [Flux lit la première couche](https://fluxcd.io/flux/components/source/ocirepositories/#layer-selector) par défaut. La référence du [modèle ARM](https://learn.microsoft.com/en-us/azure/templates/microsoft.kubernetesconfiguration/fluxconfigurations) est le digest de manifeste privé, jamais une balise mobile.

[validate.ps1](validate.ps1) vérifie la portée, le droit de lecture kubelet, le digest et l'égalité de la configuration du pilote, puis soumet uniquement une validation ARM. [stage.ps1](stage.ps1) vérifie une prévision de modification unique de la source de deux ConfigMaps, en mode incrémental. Aucun changement de sélecteur expérimental, d’image TRG, de critère scientifique ou de topologie. La prévision d'Azure ne remplace pas l'observation du comportement en cluster. La capacité effective du contrôleur Flux à s’authentifier sans secret auprès du registre privé reste à observer.

Le [lanceur](../cloud/session.py) n’écrit désormais jamais l’extension. Il exige l’identité du registre et du manifeste, un état OCI prêt ou la conformité du canal préparatoire, les six mesures de disponibilité simultanées et les contrôles de garde avant la soumission unique du pilote. Il n’existe aucune autorisation d’exposition publique ou de désactivation d’une protection. Un refus ne déclenche pas de boucle de redémarrages. Le [lecteur](../review/audit.py) reste inchangé.

~~~powershell
./first/cloud/status.ps1
./first/review/audit.ps1 -Action Receipt -OCI
./first/review/audit.ps1 -Action Read -OCI
~~~

La recette de construction déjà exécutée était `./first/bundle/build.ps1 -Revision 430e4ec49ec890a5f1b16d03484318295988fc6e`. Une nouvelle construction crée un nouvel artefact et n’est pas nécessaire au rejeu.
