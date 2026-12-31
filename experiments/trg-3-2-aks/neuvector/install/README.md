# Installation temporaire de NeuVector

Réservée aux deux nœuds de calcul autorisés du laboratoire. Le rendu hors ligne lit le chart officiel `core-2.12.0.tgz` sans créer de release Helm. Il vérifie d'abord son SHA-256 `4e2525e10b8af7fa97efd5af31c91ecb1611be6cd5a91a642e9c30a03641f06b`. Dépendances locales du rendu : Helm 3, Python 3 et PyYAML. Les miroirs privés des deux manifestes Linux amd64 de la version 5.7.0 doivent être disponibles sous les digests de `render.py`.

```sh
umask 077
python3 -I -B render.py "$CHART" --registry "$REGISTRY" --api-ip "$API_SERVICE" "$PRIVATE_ENDPOINT" \
  --nodes "$NODE0" "$NODE1" --run "$INSTALL_ID" --kube-version "$KUBE_VERSION" > nv.json
sha256sum nv.json
```

Utiliser un identifiant neuf correspondant à `nv32-[a-z0-9]{8}`. Les deux adresses sont privées, observées dans la cible et révisées avant l'envoi. Le manifeste ne contient aucun secret. Il reste privé car il contient des identifiants d'infrastructure. Sur le canal de commande déjà autorisé, avec le bon contexte isolé et le digest de transport vérifié, lancer `sh install.sh nv.json "$KUBE_SYSTEM_UID" "$NV_SHA"`. L'UID de `trg32-nv` créé doit être vérifié et conservé pour le retrait. Toute collision, absence d'un prérequis, mutation inattendue ou refus d'admission interrompt l'installation. Aucun changement de protection du cluster n'est autorisé.

Le périmètre comprend un contrôleur, un Enforcer par nœud, un rôle de lecture et les objets de service nécessaires. Le rôle cluster de lecture reste une visibilité hors namespace et constitue une limite de confiance. Les Enforcers privilégiés, avec PID hôte et modules en lecture seule, ont des capacités supérieures à celles des sondes. Une autorisation d'installation éphémère ne démontre ni l'acceptation par AKS ni une couverture de tous les workloads. Le plan de données Cilium existant reste en place. Aucun scanner, webhook global, manager, API externe ou mécanisme de désactivation des protections n'est ajouté. Les NetworkPolicies de cette installation sont limitées à `trg32-nv`.

Le script crée les matériaux TLS et le mot de passe éphémères dans un répertoire privé de l'exécuteur, les fournit aux seuls objets nécessaires, puis enlève les fichiers locaux. Le bootstrap du pont crée une autorisation distincte pour le domaine de test, voir [le mode opératoire](../live/README.md). Ne jamais journaliser de réponse contenant un jeton. L'API utilisable, l'accès aux conteneurs, l'enrôlement, la validation de certificat, le statut de quarantaine et les retours HTTP restent à constater. Les interfaces examinées sont celles du [code des types d'API 5.7.0](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/api/apis.go), des [droits du contrôleur](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/access/access.go) et de la [gestion des comptes](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/rest/user.go).

Après la dernière restauration ou l'arrêt documenté d'un essai, le retrait de ses cibles et la vérification des sauvegardes, lancer exclusivement `sh remove.sh nv.json "$KUBE_SYSTEM_UID" "$NV_SHA" "$NV_UID"`. Le retrait vérifie le namespace, les étiquettes et l'UID d'installation et utilise les préconditions UID et resourceVersion. La présence d'un objet étranger ou d'une API non vérifiable bloque le retrait final. Laisser le périmètre en l'état en cas de refus et conserver la cause. Les journaux de décision dans le namespace séparé ne sont jamais concernés.
