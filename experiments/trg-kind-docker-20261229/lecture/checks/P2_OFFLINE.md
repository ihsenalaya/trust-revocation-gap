# P2 · Contrôle hors cluster de la reprise 2.1

**Le chart épinglé passe les contrôles de rendu. Le trafic P2 reste à qualifier.** Ce contrôle a exécuté Helm en mode local, sans installation, sans requête Kubernetes ou Docker et sans téléchargement d'images. Trois agents sont attendus. Aucun agent, paquet Hubble ou pilote réel n'a été observé ici.

## Défaut reproduit et correction

Le rendu de référence inclut le namespace `cilium-secrets`. Les contrôles de préparation et de retrait de la version 2.0 exigent exactement les cinq namespaces initiaux de kind. Ils auraient refusé le sixième, y compris si Helm l'avait créé correctement. L'écart est établi par comparaison du vrai rendu avec les deux conditions du code gelé.

La version 2.1 conserve le chart, ses valeurs et les règles réseau. Le lanceur refuse toujours un namespace supplémentaire avant installation. Il relève les namespaces déclarés par le rendu, puis vérifie, après installation, l'ensemble exact, l'état actif et les UID. Il contrôle pour `cilium-secrets` les labels de version et de gestion par Helm ainsi que les annotations de la release `cilium` dans `kube-system`. Cette exception s'applique à la voie P2 uniquement et exige une déclaration dans le rendu.

L'étape `ownership` de `inventory/p2-bootstrap.jsonl` doit enregistrer `namespace_uids`. `verify_namespaces` compare cet inventaire aux objets relus avant les essais et avant le retrait du cluster dédié. Les deux appels sont présents dans la reprise. Un UID remplacé, une identité divergente, une installation incomplète ou un namespace étranger font échouer le contrôle. Aucun UID réel n'a été créé pendant la vérification hors cluster.

## Rendu vérifié

| Contrôle | Constat |
|---|---|
| Helm | `v3.18.6+gb76a950` |
| [Archive Cilium 1.20.6](https://helm.cilium.io/cilium-1.20.6.tgz) | 222 140 octets, SHA-256 `f7039072dc5b78e038aa6327deb37f6e74f9a0a659b9a2113e9616aab750d46a` |
| Cible de `helm template` | Kubernetes 1.35.0, release `cilium`, namespace `kube-system`, valeurs épinglées `manifests/p2-cilium.yaml` |
| Topologie attendue | Un plan de contrôle et deux workers Linux, CNI par défaut désactivé à la création. Le DaemonSet tolère les taints, avec anti-affinité par hôte. Une réplique de l'opérateur. |
| Images | Agent, six conteneurs d'initialisation et opérateur conformes aux deux références par digest. Aucune image tirée. |
| Hubble | Socket local configuré. Le chart déclare aussi un service interne `hubble-peer` sous TLS. Corrélation des politiques, événements de verdict, rejets et traces activés. |
| Politique | Application des NetworkPolicies Kubernetes activée en mode par défaut. Aucune NetworkPolicy, CiliumNetworkPolicy ou CiliumClusterwideNetworkPolicy créée par ce rendu. IPAM Kubernetes et conservation de kube-proxy. |
| Rôle TRG | Droit de modifier les labels des Pods par PATCH, droit de créer une NetworkPolicy et aucun droit de la supprimer ni de lire des Secrets. |
| Rôles Cilium | L'agent lit les NetworkPolicies. Son ClusterRole ne lui donne aucun droit de lecture global des Secrets. Le ClusterRole de l'opérateur Cilium inclut GET, LIST et WATCH sur les Secrets. Ces privilèges du chart restent limités au nouveau cluster dédié. |

Les deux rendus comportent chacun 21 objets. Helm génère des certificats distincts à chaque rendu. Le script calcule l'empreinte brute en mémoire et conserve uniquement des empreintes et un inventaire réduit. Après exclusion des champs de données des deux objets Secret et sérialisation JSON canonique, les deux rendus ont le même SHA-256 `354e8d226de19b11716e20a341b3bff3233b62b1730ca434abf1fc4fbe749804`. Les empreintes des sources et les paramètres contrôlés figurent dans [chart.json](chart.json). L'analyse locale emploie une configuration d'accès absente en lieu et place des identifiants du cluster.

## Vérification reproductible

Dans le dossier de reprise, `python3 -B tools/check_p2_chart.py --cached` vérifie l'archive privée du chart, compare les entrées au protocole gelé et refait les deux rendus. Sans cette option, le seul téléchargement est l'archive publique vérifiée avant utilisation. Le programme utilise Python 3.12 avec les dépendances de campagne et le parseur YAML du Python système dans un processus isolé. Les trois tests de `tests/test_chart.py` ont réussi. Ils éprouvent les refus attendus sur données artificielles et ne comptent pour aucune observation de trafic.

## Critères encore ouverts

Le lanceur redemande 8 192 Mio disponibles après création des nœuds avant toute installation. Sur une cible autorisée, la qualification devra identifier trois agents opérationnels, vérifier Hubble et conserver les événements réels. Le pilote 1 inter-nœuds doit attribuer cinq rejets consécutifs à la politique, conserver les témoins et démontrer la restauration. Le pilote 4 intra-nœud doit démontrer la transmission sans révocation. Tout résultat défavorable est conservé. Une éventuelle correction instrumentale impose une qualification versionnée.

Le plan relu comporte dix blocs, avec 15 quarantaines et 5 témoins dans chacun des deux placements. Les 40 lignes représentent des essais prévus. La disponibilité du plan et la conformité du rendu ne permettent de conclure ni au blocage réel ni à une durée de révocation.
