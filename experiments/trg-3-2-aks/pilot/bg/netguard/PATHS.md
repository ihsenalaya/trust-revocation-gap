# Portée réelle des contrôleurs avec images bénignes

Après le [contrôle de base](README.md), retirer ses cinq Pods par UID vérifié. Conserver les comptes sans jeton, les huit politiques Kubernetes et les deux politiques Cilium initiales. Aucun Deployment, ReplicaSet ou agent actif dans ces deux espaces pendant la substitution. Les Services sont réservés au banc, jamais utilisés par une configuration d’admission ou un client externe pendant cette étape.

Les six Services reproduisent les sélecteurs et ports de `deploy/render.py` après adaptation par `staged.py`. Les sept NetworkPolicies de `network_review.py` complètent la clôture du parent. Les deux nouvelles CiliumNetworkPolicies ciblent chaque couleur par tentative **et** rôle, sans marqueur de sonde. Elles refusent les sorties vers IMDS et les échanges avec les entités host et remote-node. Le refus général de sortie provient du refus par défaut et de la liste d’autorisations strictes des NetworkPolicies. Un refus Cilium de toute destination world risquerait de neutraliser l'autorisation de l'API privée.

Ce contrôle ne publie aucun webhook. Les cinq Pods utilisent seulement l’image de test épinglée. Les quatre écouteurs ouvrent leurs ports sur leurs IP de Pod et vérifient chacun leur propre écoute en local. L’unique capacité ajoutée sur les deux substituts est NET_BIND_SERVICE pour TCP 443. Les clients n’appellent que les cinq substituts. Aucun appel vers IMDS, les nœuds, le serveur d’API ou un réseau externe depuis ces clients. La relecture de gestion passe par kubectl.

| Origine | Destination | Attendu sur IP de Pod et Service |
|---|---|---|
| load | proxy | 443 du Service vers 8443 du Pod autorisé |
| load | backend témoin | 8080 autorisé sur le Service et le Pod |
| proxy | Blue et Green | 443 autorisé, validation 443 vers 8443 refusée |
| Blue et Green | backend | 8080 autorisé, 8081 refusé sur IP de Pod |
| load | Blue et Green directement | 443 refusé |

## Commandes

Réutiliser les variables et fonctions Bash du [contrôle de base](README.md) dans le même contexte privé. Fournir `$PRIV/peers.json` avec uniquement les deux listes non vides `api_destinations` et `webhook_sources`. Y consigner les adresses IPv4 privées exactes réellement identifiées pour le serveur d’API et ses connexions au validateur. Une adresse d’origine inconnue, un nœud ou une adresse de Pod ne doit pas être remplacé par une plage générale. Les exceptions sont soumises à vérification séparée sur la cible. Les droits additionnels sont la création des Services internes et la liste des EndpointSlices de l’espace applicatif.

```bash
python3 -I -B test_paths.py -v
q() { python3 -I -B paths.py "$1" "${cfg[@]}"; }
k auth can-i create services -n trg31-bg
k auth can-i list endpointslices.discovery.k8s.io -n trg31-bg
q services > "$PRIV/six.json"
k create -f "$PRIV/six.json"
r paths < "$PRIV/peers.json" > "$PRIV/services-bound.json"
q policies < "$PRIV/services-bound.json" > "$PRIV/extra.json"
k create -f "$PRIV/extra.json"
r paths < "$PRIV/peers.json" > "$PRIV/path-before.json"
q backend < "$PRIV/path-before.json" > "$PRIV/path-backend.json"
k create -f "$PRIV/path-backend.json"
k -n trg31-bg wait --for=condition=Ready pod/path-backend --timeout=90s
r paths < "$PRIV/peers.json" > "$PRIV/with-backend.json"
q colors < "$PRIV/with-backend.json" > "$PRIV/path-sides.json"
k create -f "$PRIV/path-sides.json"
k -n trg31-bg wait --for=condition=Ready pod/path-blue pod/path-green --timeout=90s
r paths < "$PRIV/peers.json" > "$PRIV/with-colors.json"
q proxy < "$PRIV/with-colors.json" > "$PRIV/path-proxy.json"
k create -f "$PRIV/path-proxy.json"
k -n trg31-bg wait --for=condition=Ready pod/path-proxy --timeout=90s
r paths < "$PRIV/peers.json" > "$PRIV/with-proxy.json"
q load < "$PRIV/with-proxy.json" > "$PRIV/path-load.json"
k create -f "$PRIV/path-load.json"
k -n trg31-bg-system wait --for=jsonpath='{.status.phase}'=Succeeded pod/path-load --timeout=75s || echo 'Conserver le statut et les journaux'
r paths-after < "$PRIV/path-before.json" > "$PRIV/path-after.json"
q verify < "$PRIV/path-after.json" > "$PRIV/path-verdict.json"
```

Si le Service attend encore la publication de son EndpointSlice, relire la correspondance après stabilisation avant de créer le client concerné, avec des noms de fichiers distincts. Aucune adoption de ressource par nom. Conserver les identifiants de création et retirer les cinq substituts `path-*` par UID sous les mêmes contrôles de sauvegarde. Le retrait du parent vise exclusivement les Pods `bg-*`. Vérifier l'absence de tout endpoint résiduel avant un changement d'image.

## Interprétation et étapes distinctes

Les trois cycles prévoient 36 échos corrélés entre les clients et les serveurs et 30 ouvertures interdites. Les six échos supplémentaires vers le témoin utilisent les deux règles étroites de [la projection du client](../adapter/aliases.py). Le total attendu est de 17 NetworkPolicies et 4 CiliumNetworkPolicies. Le lecteur compare les UID des Services, Pods, comptes, règles et l'identité des conteneurs. Il vérifie la destination des EndpointSlices, les ports, les cinq journaux, les séquences et chaque ticket reçu. Ce sont des contrôles TCP par segment. Ils ne mesurent ni une requête traversant tous les relais, ni TLS, ni un verdict noyau. Aucun état de conformité historique ne peut être émis.

La version finale des contrôleurs utilise des comptes distincts et des rôles Kubernetes, contrairement aux substituts. Les règles de flux elles-mêmes sont identiques. Vérifier les sources et traductions des connexions de l'API et l'exception de l’hôte avec le vrai trajet d’admission bénin, avant activation historique. Une exception improuvée reste indéterminée. Les adresses de nœuds et de Pods ne sont pas sélectionnables par ipBlock dans [Azure CNI Cilium](https://learn.microsoft.com/en-us/azure/aks/azure-cni-powered-by-cilium#why-is-traffic-being-blocked-when-the-networkpolicy-has-an-ipblock-that-allows-the-ip-address). Les limites de la politique locale s'appliquent aussi aux refus des entités hôte.

Le lanceur parent `deploy/lab.py` vérifie explicitement un contexte kind et trois conteneurs Docker. Il ne fonctionne pas sur AKS. Le rendu AKS `staged.py` conserve les Deployments à zéro. La mise en service réelle par étapes reste conditionnée à l'inventaire signé du cluster privé jetable, aux signatures de plateforme et à l'admission, au contrôle de la décision, à la liaison cgroup, aux preuves d'attachement et d'application, au routage TLS de bout en bout et aux sondes chronométrées du protocole d'origine.
