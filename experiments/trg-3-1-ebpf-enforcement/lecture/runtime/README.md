# P1/P4 · Présence et activité après une décision d'éviction

Contrôle indépendant hors ligne, Python standard 3.10+. Aucun déploiement, accès au runtime ou résultat de terrain. Le format vise une nouvelle série `evict` sur deux workers Linux partageant le même démarrage et le même domaine d'horloge kind. Les séries de quarantaine réseau dont le Pod doit rester actif relèvent du [vérificateur D/E](../verifier/README.md).

```sh
python3 -I -B test_runtime.py
python3 -I -B replay.py ESSAI.json --seal SHA256_EXTERNE
python3 -I -B replay.py ESSAI.json --seal SHA256_EXTERNE --network PAQUET_DE --network-seal SHA256_PINS
```

Sortie JSON à conserver en privé. Retour 0 pour un suivi complet, 1 pour censure, 2 pour mesure inexploitable. Aucun de ces codes ne valide une efficacité de sécurité. Les huit tests incluent données fabriquées, horloges incompatibles, PID réutilisé, cgroup déplacé, membres absents et réemploi en mémoire des journaux synthétiques D/E.

## Données et chaîne de confiance

Le fichier JSON entier est épinglé à la collecte, avec une empreinte conservée séparément. Le test `fixture` montre le schéma. L'enveloppe contient `plan`, `frames` et éventuellement `admissions`. Les temps sont des nanosecondes UTC avec incertitude incluse. Le collecteur autorisé doit vérifier les horloges et la provenance des pièces, sceller les originaux et établir le lien de la décision avec le contrôleur. Ce lecteur ne reconstruit pas à lui seul ces faits.

* Le plan porte `run`, `boot`, `backend`, `namespace`, `assessment_uid`, `workload_uid`, `image`, `generation`, `state=REVOKED`, `action=evict`, `nodes` et `initial` (une ou deux entrées uid/cid). Fixer les bornes `t0_lo` et `t0_hi` depuis la décision authentifiée et son encadrement d'horloge. Préenregistrer `horizon_s=120` après la dernière confirmation initiale et `cap_s=180` depuis T0, identiques entre profils. Ne pas renouveler un ancien essai.
* Un flux API par lecture complète des Pods, ReplicaSets et Deployment. Deux flux CRI et deux Linux, un de chaque par worker. Chaque ligne porte `stream`, `node` (vide pour API), `run`, `boot`, `seq` depuis 1, `lo`, `hi`, `valid` et `items`. Les objets de `collect.py` définissent les clés requises. Une liste API contient aussi les Pods Pending ou en suppression. Une identité vue uniquement au runtime, sans chaîne API attribuable, rend ce contrôle indéterminé.
* Les admissions sont des événements CREATE projetés par un lecteur d'audit autorisé avec `run`, `request_uid`, `namespace`, `workload_uid`, `image`, `lo`, `hi` et `allowed` booléen. La liaison avec le workload est à établir en amont. L'UID de requête n'est jamais assimilé à l'UID d'un Pod. Sans audit, zéro événement ne prouve aucun refus.

## Adaptateur de collecte

Le module `collect.py` n'a aucun lanceur de terrain. Un opérateur autorisé doit injecter la garde hôte et contrôler verrou, nœuds, cible, droits et complétude. `frame(plan, stream, node, seq, read)` encadre l'appel et élargit de 5 ms par côté. Pour API, `read` récupère directement les trois objets ou listes sous contrôle puis appelle `api(plan, dep, sets, pods)`. Pour chaque worker conserver un `Reader(plan, node, guard)` sur tout l'essai. Appeler `cri()` et `linux(api_uids)` avec les UID connus à chaque cycle. La garde fournit `verified_reader(plan,node)` sur le nœud déjà identifié, avec `crictl_ps_all()`, `crictl_inspectp(cid)`, `cat(path)`, `inode(path)` et `subdirs(path)` en lecture seule. La dernière retourne les noms courts et signale une absence certaine par FileNotFoundError. Ne jamais traduire une erreur d'accès en absence. Cet adaptateur n'est pas raccordé à une cible réelle. La résolution des cgroups doit être qualifiée avant utilisation.

## Interprétation

Viser un échantillon toutes les 250 ms. Le lecteur rejette les sauts au-delà de 750 ms. Il réarme la confirmation après présence et exige une seconde d'absence stable sur chacun des cinq flux. La fin globale inclut les remplaçants et les changements de CID. Chaque flux conserve épisodes, dernière présence, première absence terminale et intervalle de fin. Un plafond atteint sans les observations requises laisse la conclusion censurée. Les sondages peuvent manquer des événements très brefs.

Les ticks CPU sont les accroissements utime + stime du même PID et même démarrage entre deux observations entièrement postérieures. Ils n'établissent ni service utile ni dernière instruction exécutée. Le contrôle complémentaire de `service.py` reprend les journaux appariés, les défis et les réponses D/E. Il exige l'identité de la même charge et du même essai. Les réponses aux requêtes initiées après T0 sont séparées des succès à temps. Des journaux tronqués par l'éviction restent inexploitables. Sans ces pièces le travail utile est non mesuré. Même sans réponse observée, la cessation de capacité et l'effet réseau restent indéterminés.
