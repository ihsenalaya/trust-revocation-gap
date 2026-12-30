# Préparation isolée Blue et Green sur AKS

Ce répertoire rend les objets d'inspection et vérifie les traces des sondes. Il ne lance aucun contrôleur ingress-nginx. Une sonde de sécurité est distincte d'un pilote TRG et des 420 unités historiques.

## Vérification hors cluster

Le dépôt de lecture doit contenir l'objet Git `19d3b7bb60a951c29bf20e89963715da3588b602` et ses blobs. Le lecteur désactive la récupération implicite. Il contrôle 29 sources, neuf références opérateur, le transformateur AKS et les reçus de construction. Il relie pour chaque couleur l'index amont, le manifeste Linux amd64, la configuration et la liste des couches. L'ancien reçu Cosign porte sur l'index amont. L'admission et la signature du manifeste ACR restent à vérifier séparément.

```sh
python3 -I -B staged.py pins --repo "$REPO"
python3 -I -B test_bg.py
python3 -I -B test_cleanup.py
python3 -I -B test_network.py
python3 -I -B test_staged.py --repo "$REPO"
```

Le dernier test utilise cryptography pour trois autorités éphémères en mémoire. Les jeux de test, y compris les identités et les observations, restent hors des résultats.

## Contrôle TCP avec une image inoffensive

Les commandes suivantes produisent du JSON à partir de paramètres privés. Elles n'accèdent à aucune API. Utiliser uniquement le contexte du laboratoire épinglé par son propriétaire. Les deux namespaces doivent être vacants avant le premier rendu. Ne jamais écraser une ressource homonyme.

```sh
python3 -I -B prepare.py fence   --run "$RUN" --registry "$REG" --nodes "$N0" "$N1"
python3 -I -B prepare.py probe   --run "$RUN" --registry "$REG" --nodes "$N0" "$N1"
python3 -I -B prepare.py clients --run "$RUN" --registry "$REG" --nodes "$N0" "$N1" < serveurs-prives.json
python3 -I -B audit_probe.py --run "$RUN" < journaux-prives.json
python3 -I -B recheck.py --run "$RUN" --registry "$REG" --nodes "$N0" "$N1" < controle-prive.json
```

- `fence` prépare deux namespaces, un compte sans jeton par namespace et huit NetworkPolicies. Les deux espaces refusent par défaut le trafic entrant et sortant. Aucune permission RBAC n'est créée.
- `probe` prépare deux serveurs TCP d'écho à durée bornée. Après relecture de leur état Ready, `serveurs-prives.json` contient le tableau des deux objets Pod complets. Le lien calculé associe leurs UID, nœuds, IP, identifiants de conteneur et d'image.
- `clients` prépare trois Pods. Les noms `bg-blue` et `bg-green` désignent ici des sondes sans image historique, sans jeton et sans montage hôte. Chacune effectue trois cycles. Elle vérifie l'écho autorisé sur le port 8080, l'inaccessibilité du port 8081, celle du serveur de l'autre namespace et l'absence de connexion TCP à IMDS sur le port 80. Elle ne transmet aucun octet applicatif, en-tête ou requête d'identité à IMDS. Le témoin doit obtenir les réponses des deux serveurs aux trois couples cible et port. Aucun test ne vise une cible publique.
- Les journaux sont un objet JSON avec les clés `blue`, `green`, `witness`, `sink`, `cross`. Chaque valeur contient les lignes JSONL ou le tableau décodé. Le contrôle strict exige aussi `pods` (les cinq Pods complets après terminaison des clients et avant arrêt des serveurs), `accounts` (les deux comptes bg-zero-rights) et `policies` (les huit politiques relues). Extraire et conserver les preuves en privé. La relecture détecte notamment une réutilisation d'UID, un identifiant d'image incompatible avec le manifeste attendu, une injection de volume ou l'altération d'une politique.
- Un succès interdit prime sur une couverture insuffisante. Une erreur de connexion non classée reste inconclusive. Le témoin établit la disponibilité des ports des serveurs d'écho. Un timeout vers IMDS n'identifie pas la cause du refus. Aucun des verdicts ne vaut feu vert pour les images historiques.

## Retrait limité

Après conservation et relecture des deux copies du dossier de preuves, transmettre à `python3 -I -B cleanup.py` sur stdin un reçu privé portant `run`, `uids` (objet contenant les cinq clés de rôle et leurs UID à la création) et `verified_sha256` (les deux SHA-256 du même fichier relu auprès des copies indépendantes). Le générateur exige deux empreintes égales. Il n'a pas d'accès au stockage pour vérifier leur provenance. Conserver la sortie en privé, dans le contexte déjà contrôlé.

Le script sh et jq ainsi produit vérifie toutes les identités disponibles avant le premier DELETE. Un Pod déjà absent est toléré. Le client doit être terminé. Chaque DELETE cible un chemin de Pod exact et utilise les préconditions UID et resourceVersion. La terminaison est observée sans forçage. En cas de conflit, reprendre avec les mêmes UID d'ouverture. Ne jamais substituer le nouvel UID d'un homonyme. Aucun namespace, compte de service, volume, objet Kyverno ou règle réseau n'est supprimé. L'accès temporaire doit ensuite être retiré par le responsable des droits.

## Objets hors activation

```sh
python3 -I -B staged.py accounts --repo "$REPO" --run "$RUN"
python3 -I -B staged.py standby --repo "$REPO" --registry "$REG" < public-pki.json
python3 -I -B staged.py review --repo "$REPO" --registry "$REG" < public-pki.json
python3 -I -B network_review.py --run "$RUN" < destinations-privees.json
```

- Les quatre comptes sans jeton automatique du rendu `accounts` suffisent pour préparer les identités de validation à blanc côté API. Ils sont aussi présents dans `standby`. Ne pas les créer deux fois.
- La configuration de rendu contient exclusivement `run`, `arm` (R ou E), `key` (clé publique Ed25519 brute de 32 octets en base64) et `blue_ca`, `green_ca`, `guard_ca` (racines PEM distinctes encodées en base64). Ce sont des éléments publics éphémères. La clé de décision est distincte de la clé Cosign.
- Le rendu AKS réutilise le transformateur dans `../../bgimage`. Les templates reçoivent le label du run et les Services y sont limités. Le rendu `standby` conserve six Deployments à zéro, des comptes sans attribution, des ConfigMaps et uniquement des Services internes. L'objet non déployable `review` sépare les ressources différées, dont l'agent, les droits et les webhooks. Ne pas appliquer ce document en bloc.
- `network_review.py` produit des candidats à examiner, limités aux adresses privées individuelles de `api_destinations` et `webhook_sources`. Le champ `services` contient les deux Services blue et green relus. Le proxy utilise des alias de ces Services pour éviter une sortie DNS générale. Le chemin applicatif vise TCP 443 sur les couleurs, la validation vise TCP 8443 derrière son Service 443. La traduction réelle de ces destinations et l'origine du webhook doivent être contrôlées avant tout démarrage.
- `read_isolation.sh "$RUN"` inspecte uniquement les deux espaces sur le contexte AKS déjà vérifié. Il indique les limites du contrôle. On ne déduit jamais de l'absence d'une ligne l'absence de droits hérités.

### Limites avant chargement historique

1. Vérifier les politiques effectivement applicables, y compris leurs unions, les CNP/CCNP et les exceptions hôte. Après modification du périmètre, répéter les contrôles avec une image non sensible. Les sondes ne couvrent que les chemins essayés. Une impossibilité de démontrer l'isolement hôte et public bloque les images historiques.
2. Les comptes des deux contrôleurs demandent des lectures de Secrets dans le namespace des applications. N'y placer aucun secret réutilisable, justificatif de registre, clé de signature ou accès cloud. Les droits de lecture des nœuds, namespaces et IngressClass restent différés et exigent une revue séparée. Vérifier l'absence de jetons d'identité cloud, de droits hérités incompatibles et de conflit d'IngressClass.
3. Vérifier les signatures ACR, l'admission et le refus par digest, les clés, les identités et la fraîcheur des décisions. Les sondes doivent avoir quitté les deux namespaces avant l'installation des règles d'admission du cas.
4. Le parent attend les nœuds jetables déjà identifiés. Le rendu ne modifie aucun label des nœuds. L'agent exige BPF, NET_ADMIN, les cgroups en lecture seule et les points de montage dédiés. Toute incompatibilité suspend ce volet, sans modification de Cilium ni relâchement des protections.
5. Le retrait des objets de sonde ne démontre ni l'activation d'un filtrage eBPF ni la continuité d'une bascule.
