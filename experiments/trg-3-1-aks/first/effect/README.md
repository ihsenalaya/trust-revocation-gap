# Contrôle de convergence de q1-fence

Sonde préliminaire de la politique réseau existante dans `trg-q1`. Une seule instance Python 3.12 par essai, dans le Pod superviseur séparé. Le déclenchement, les 30 s de référence sur l’horloge monotone du superviseur, les appels toutes les 250 ms, la durée de suivi et le scellement relèvent du pilote. Le module n’appelle aucun contrôleur TRG et ne crée aucun objet.

## Accès à prévoir

Lier dans le seul namespace `trg-q1` un Role au ServiceAccount `q1-collector` du superviseur. Voici les seules entrées nécessaires de `rules`.

```yaml
- apiGroups: ["networking.k8s.io"]
  resources: ["networkpolicies"]
  resourceNames: ["q1-fence"]
  verbs: ["get", "patch"]
- apiGroups: [""]
  resources: ["pods"]
  resourceNames: ["q1-target", "q1-witness", "q1-client"]
  verbs: ["get"]
```

Le jeton projeté doit avoir pour audience celle de l’API Kubernetes. Utiliser le montage standard de jeton et CA ou fournir `Fence(token_path=..., ca_path=...)`. Le contrôle du sujet JWT écarte les erreurs de montage. L’API authentifie le jeton et contrôle les permissions. Le transport direct vers `kubernetes.default.svc:443` exige DNS interne et TLS vérifié avec la CA montée. Aucune redirection, aucun kubeconfig et aucune relance de requête. Le délai de socket de trois secondes s’applique à chaque opération réseau. Prévoir un délai global dans le pilote.

RBAC limite le PATCH à un objet, sans restriction de champ. Seul le code ci-joint limite le changement au sélecteur. Avant le signal initial, vérifier indépendamment que le namespace est dédié, que personne d’autre ne peut créer ou réétiqueter de Pods, qu’aucun autre Pod ne porte `trg-role=target` ou `disabled`, et qu’aucune autre politique ne perturbe les observations. La sonde ne peut énumérer les Pods ou politiques. Les permissions Ingress d’autres politiques peuvent s’additionner.

## Séquence et preuves

1. Créer `f = Fence()`, journaliser `f.read()` et exiger `ok` et `mode == "disabled"`. Transmettre seulement sur le canal privé les données nécessaires de `f.bindings[role]`, dictionnaire avec `ip` et `uid` pour les rôles `target`, `witness`, `client`. Les valeurs sont renouvelées après chaque succès et vidées à chaque refus. Ne jamais journaliser l’instance ou les bindings.
2. Démarrer le client. Vérifier la référence des deux destinations, l’identité et les horloges. Attendre les 30 s entières sur le chronomètre du superviseur.
3. Journaliser `f.block()` et exiger `ok` et `mode == "target"`. Pendant le suivi, journaliser `f.read()` pour confirmer le même état, la même version et les mêmes identités.
4. Si `restore_eligible` est vrai, faire une seule tentative de `f.restore()` avec la même instance, y compris si le suivi échoue. Journaliser le reçu, vérifier `disabled`, puis conserver les observations de reprise. Une dernière lecture est possible. Maintenir les trois Pods Running jusqu’à la fin des vérifications.

Les trois Pods doivent avoir exactement les noms attendus, leur rôle dans `trg-role`, trois UID et adresses distincts, sans réseau hôte. Cible et témoin sont sur le même nœud, le client sur l’autre. Tout changement d’UID, d’adresse ou de placement invalide la comparaison. L’état Ready est consigné séparément. La politique doit être de type Ingress seul, sans autorisation et avec le seul sélecteur `trg-role`. L’API peut omettre la liste vide `ingress`. Les tests JSON Patch portent sur UID, resourceVersion et spécification complète avant remplacement de la valeur du label. Un GET relit la nouvelle version. Aucune adoption de version concurrente.

Le reçu JSON contient `operation`, `ok`, `reason`, `mode`, `placement`, `restore_eligible`, `started`, `ended` et `events`. Pour chaque appel, `verb`, `resource`, `status`, `before`, `headers` si disponibles et `after` encadrent la requête. Les UID et versions sont représentés par empreintes SHA-256. Chaque instant associe `lo_ns`, `utc_ns`, `hi_ns` dans cet ordre sur les horloges monotone, civile UTC et monotone du superviseur. Pour un PATCH confirmé, retenir la fenêtre large de `before.lo_ns` à `after.hi_ns`. Les temps de retour de l’API ne prouvent aucun filtrage du trafic. Comparer les résultats client de la cible et du témoin en tenant compte des intervalles de requêtes et du décalage entre domaines d’horloge. Un échantillonnage à 250 ms ne donne pas un instant exact d’application.

Tout refus donne `ok=false` et `mode="unknown"`. Suspendre, conserver les reçus et ne jamais passer outre. Une réponse de PATCH perdue peut cacher un changement effectif. Sans réponse valide attribuable à l’écriture, en cas de version étrangère ou si la restauration échoue, demander une vérification indépendante de l’état réel avant tout nouvel essai. Ne pas renouveler automatiquement un PATCH ni créer une nouvelle instance pour forcer le retour.
