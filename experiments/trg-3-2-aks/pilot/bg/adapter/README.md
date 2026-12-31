# Actions isolées pour les deux pilotes Blue-Green

[Le lanceur historique](../../../../trg-3-1-ingressnightmare-blue-green/deploy/lab.py) exige trois conteneurs kind, un kubeconfig vers la boucle locale et un émetteur construit pour le registre historique. Le [rendu AKS](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg/staged.py) laisse six Deployments à zéro et diffère les droits, les webhooks et l’agent. Il ne donne aucun feu vert. L’adaptation reprend la commande native du proxy et la décision TRG signée du banc. Elle n’installe ni le cluster ni les rôles ni les secrets ni les composants système. Aucune action n'est un verdict scientifique.

## Conditions d’usage

Réserver ces actions à un banc privé déjà isolé et explicitement jetable. Les [sondes TCP](../netguard/PATHS.md) ne qualifient pas les images historiques. Une cible non attestée, un simple label de nœud ou une hypothèse sur l'accès aux métadonnées ne suffisent pas. Aucun chargement de Blue sans vérification indépendante des vrais chemins, du contexte privé, des deux nœuds, de l’absence de capacités cloud utilisables et de l’impossibilité de communiquer avec des tiers. Le compte du contrôleur ingress peut lire les Secrets du namespace du banc. N’y utiliser que les certificats jetables dédiés. Ne jamais déposer une clé de signature d’avis dans le cluster.

Une fois le banc installé par l’opérateur habilité, relever les UID des deux namespaces et des objets détenus, le démarrage des deux workers et les identités d’exécution. Le contrôleur TRG et le serveur de garde doivent avoir chacun une réplique disponible, les deux instances de l’agent doivent être prêtes et le webhook TRG doit être limité aux Pods du banc en mode Fail. L’agent doit déjà être qualifié sur une application inoffensive. La garde de démarrage de Blue exige une liaison vérifiée au cgroup avant l’ouverture. Aucun de ces points n’est démontré par la réussite des tests logiciels.

## Résolution et témoin

Depuis ce dossier, définir BG31 avec le chemin absolu de la copie épinglée de `direct88/bg`. L’entrée de `aliases.py` est le relevé privé de `readback.py paths` comprenant exactement les six Services du banc et les deux listes des origines et destinations autorisées. Les deux sorties de test ne constituent pas une autorisation de chargement.

```bash
set -eu
umask 077
python3 -I -B test_action.py -v
python3 -I -B aliases.py "$RUN" < "$PRIVATE/path-before.json" > "$PRIVATE/aliases-review.json"
```

La projection `hostAliases` lie les six noms internes aux six ClusterIP IPv4 privées distinctes, après vérification des UID, sélecteurs, services, ports et absence d’entrée publique. `proxy`, `load` et `controllers` en sont les sous-ensembles nécessaires pour `spec.template.spec.hostAliases`. Toute modification des Services impose un nouveau contrôle. Ne pas ouvrir de DNS général. Le client officiel envoie aussi une requête témoin par seconde vers backend. Les règles antérieures ne couvrent que load vers proxy. Les deux candidats de `witness_candidates` demandent uniquement load vers backend en TCP 8080, avec sélecteurs de rôle, namespace et tentative dans les deux sens de la politique. L’opérateur doit les relire, les vérifier sur des substituts et requalifier le chemin avant usage. La projection ne les applique pas.

## Commandes ponctuelles

[Le client direct](action.py) accepte une action à la fois sur un contexte kubectl explicitement approuvé. Le dossier privé doit contenir l'inventaire signé `approval.json` et sa signature Ed25519 brute `approval.sig`, la sortie originale `review.json`, `provenance.json` et une qualification indépendante `isolation.json`. La clé publique d’inventaire fournie par l’opérateur hors du dossier est indépendante de la clé de décision TRG. Le schéma `trg.bg.aks/1` est contrôlé par `qualify`, `Action.__init__` et `stage`. Il porte la période de validité en nanosecondes UTC, les actions explicitement autorisées, les trois empreintes, les identités, les contrôles vérifiés et les références publiques. `nodes` associe chaque nom au couple UID et boot. Les clés de `uids` ont la forme Kind/namespace/nom, avec un champ central vide pour un objet global. Aucun permis favorable ni clé privée n’est fourni. L’opérateur doit actualiser les identités et permissions scellées quand de nouveaux objets apparaissent et après réception des preuves indépendantes.

La commande suivante est la forme commune des actions. Conserver la sortie privée de chaque appel et son horodatage. L'outil ne fournit aucune répétition automatique.

```bash
python3 -I -B action.py "$ACTION" "$PRIVATE" --operator-public "$OPERATOR_PUBLIC"
```

| Action | Objet et limite |
|---|---|
| `scope` | Vérifie et restitue la portée liée aux UID des Deployments, des ATA et des Services de validation, aux digests et à l’attestation de provenance. |
| `issue-prepare`, `issue-drain`, `issue-full` | Lisent sur stdin le ConfigMap produit par l’émetteur ACR hors cluster. Vérification Ed25519, CVE, images, génération croissante, fraîcheur et ordre sans retour à Blue. Écriture bornée à la règle TRG, avec préconditions UID et version de ressource lors des changements. |
| `start-backend`, `start-proxy`, `start-blue`, `start-green` | Une seule réplique, dans le namespace du banc uniquement. Contrôler préalablement Kyverno, les signatures Cosign et la liaison de la garde. Vérifier ensuite les identités et les routes réellement servies. |
| `validation`, `suspend`, `green-validation` | Le webhook Ingress reste en mode Fail. Le Service sur 443 vise 8443 sur le Pod. La suspension utilise le Service sans endpoint. Green exige sa CA et son propre Service. |
| `probe-blue`, `probe-green` | Annotation bénigne à blanc côté serveur. Corréler au journal d’admission du bon contrôleur et à son identité. Le succès de la commande seul laisse cette attribution indéterminée. |
| `route1`, `route2`, `route3` | Reprennent dans l’instance de proxy vérifiée les commandes natives revoke, switch et retire. Le changement de couleur intervient au deuxième acquittement. L’ACK ne démontre ni l’isolement de Blue ni l’absence d’erreur côté client. |
| `retire-blue` | Réduction du seul Deployment Blue après retrait complet, sondes sur les instances vivantes, fin de fenêtre et sauvegarde. Aucun retour automatique ni suppression de namespace. |

L’émetteur autorisé utilise la sous-commande `issue` du binaire `trg-bg` de la version ACR **control**, avec le FQDN du registre effectivement épinglé dans `TRG_BG_REGISTRY`. Le binaire de l’image **gate** refuse cette fonction. Le bail est de 12 s. Le renouvellement toutes les 4 s exige un chemin privé assez rapide. Mesurer sa latence avant le terrain. L’échéance de drainage interne de 14 s ne peut pas être prolongée. Les bornes plus strictes du [protocole](../../../../trg-3-1-ingressnightmare-blue-green/PROTOCOL.md) s’appliquent en parallèle. En particulier, une protection sélective non démontrée à +3 s exige la demande d’isolement complet. Le repère T0 est l’écriture acquittée de l’ancre de retrait du contrôleur. La réception de l’avis par l’API ne suffit pas.

Le [client HTTPS](../../../../trg-3-1-ingressnightmare-blue-green/deploy/client.py) est distinct du proxy et du décideur. L’image bench contient seulement les deux sources serve et spec. Le processus load doit aussi disposer du client et du générateur originaux dans leur arborescence relative en lecture seule, du certificat public de la boutique et de l’inventaire de ses deux destinations. Il ne reçoit ni kubeconfig ni identité Azure. La commande native est `python3 -I -B deploy/client.py "$CLIENT" "$CLIENT_SHA" "$NEW_CAPTURE"`. Les 110 s incluent 440 demandes métier, 110 témoins et un flux long. Le client et le proxy ne remplacent ni les sondes directes des Services et des Pods, ni la preuve eBPF, ni l’observation des processus. Aucune de ces étapes logicielles ne valide les deux pilotes à elle seule.
