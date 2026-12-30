# Contrat privé de l’adaptateur et du rejeu

Le coordinateur est un composant autorisé du laboratoire. Il authentifie les lectures Kubernetes, réserve le bras, fixe les empreintes des programmes et des images réellement exécutés, vérifie les autres politiques actives et archive les originaux. La détection d’un accès concurrent, d’un changement de nœud ou d’une perte de réservation interdit la commande. Le programme ne peut pas démontrer lui-même qu’une vue Kubernetes est complète ou que les deux sites de conservation sont indépendants. Ces contrôles et la provenance du scellé extérieur doivent être attestés séparément.

## Précontrôle local

```sh
python3 -I -B readiness.py INVENTAIRE_PRIVE.json
```

Entrée JSON scellée par un lecteur autorisé. Le lecteur attendu enregistre les valeurs suivantes.

| Champ | Contrat |
| --- | --- |
| `cluster_uid`, `nodes` | UID de kube-system et deux noms de nœuds ordonnés |
| `images` | Tableau associatif `controller`, `enforcer` vers `sha256:<64 hex>`, digests réellement exécutés |
| `snapshot` | `cluster_uid`, `utc_ns`, `daemonset`, `service`, `controllers[]`, `enforcers[]`, `slices[]` |

Les objets du snapshot conservent les champs Kubernetes lus par [readiness.py](readiness.py). Retirer variables d’environnement, annotations étrangères et champs inutilisés en amont. Pour une projection de List, vérifier la version et le type de la liste avant de rétablir les champs `apiVersion` et `kind` éventuellement absents des éléments. Ne jamais corriger des champs présents en désaccord. Le précontrôle impose un âge maximal de 60 s, les deux instances du DaemonSet et des EndpointSlices ne desservant que les contrôleurs attendus. Il ne valide ni le certificat, ni les permissions réelles, ni l’efficacité de la quarantaine.

## Pont NeuVector

L’identité de l’adaptateur ne reçoit pas de droit d’écriture Kubernetes. Les deux fonctions externes `kubeget` et `resolve` appartiennent au coordinateur autorisé. Seul le processus du pont reçoit les chemins des deux fichiers montés. Le pont appelle les trois opérations dans cet ordre sur le bras NeuVector approuvé.

```python
from adapter import Bridge, LiveReader, Transport

reader = LiveReader(config, kubeget, resolve)
api = Transport("neuvector-svc-controller-api.neuvector.svc", ca_file, key_file)
session = Bridge(trial_id, config, target_node, api, reader, append_durable)
# Appels séparés aux jalons réels, chacun conditionné aux vérifications du coordinateur.
session.apply("withdraw", original_pod_uid)
session.apply("replacement", replacement_pod_uid)
session.apply("restore", replacement_pod_uid)
```

Ce fragment décrit les signatures. L’enchaînement réel doit respecter les deux fenêtres documentées. `kubeget(path)` renvoie un objet issu d’un GET authentifié particulier. Refuser les redirections, les erreurs, les réponses tronquées et toute source en cache. `resolve(action,uid)` rend les champs ci-dessous après contrôle actif de la réservation et des identités.

* `exclusive_until_ns`, `cluster_uid`, `namespace_uid`, `uid` du Pod et noms `pod`, `replicaset`, `assessment`. Le Deployment vient de `config.Workload`. La réservation doit rester exclusive pendant toute la durée de l’action. La borne résiduelle de 3 s vérifiée à chaque lecture est un minimum local. Le coordinateur surveille la durée totale et bloque un second écrivain.
* `payload_b64` et `source_signature` sont respectivement les octets signés de la source contrôlée et sa signature Ed25519 en Base64 standard. La signature de source et celle du journal utilisent deux clés différentes. Les décisions REVOKED doivent avoir pour intention `revoke`. Seule une intention `grant` autorise la levée. Une intention `renew` ne rétablit jamais la confiance retirée.

`append_durable(dict)` persiste en JSONL avant de rendre la main. Le pont relit le journal, le Pod, les propriétaires et l’ancre avant le PATCH, puis après l’observation. Les seuls éléments adressés par l’API sont les identifiants complets de conteneur et de sandbox attestés. Aucune découverte par nom libre. Chaque commande a une intention, une réponse validée et au maximum huit cycles de contrôle. Les POST, suppressions, nouvelles tentatives de PATCH et levées sur erreur sont absents. Une rupture pendant un PATCH laisse une opération incertaine, à conserver pour rapprochement manuel sans redémarrage de cette instance. Une réponse de configuration portant un motif de quarantaine tiers interdit sa levée. Le motif utilisateur de NeuVector est commun à plusieurs utilisateurs. Il ne remplace donc pas une réservation exclusive ou une preuve de l’auteur.

Il existe une fenêtre entre la dernière lecture et le PATCH. L’API distante n’offre pas de transaction atomique commune avec Kubernetes. Une trace d’API complète démontre une tentative et une observation de commande, pas l’effet noyau. La protection à la recréation mesurée inclut le délai nécessaire à l’adaptateur pour identifier puis mettre en quarantaine le nouvel UID.

## Format de conservation et commande

```sh
python3 -I -B review.py COPIE_PRIMAIRE COPIE_SECONDAIRE SHA256_EXTERNE_INDEX REPERTOIRE_NEUF
```

Chaque copie constitue un répertoire privé avec un `index.json` et un sous-dossier par `id` proposé. Fournir l’empreinte SHA-256 exacte des octets de l’index, avec son éventuel LF, issue d’un reçu extérieur à ces copies. Rejeter les chemins liés, les copies identiques par inode, les clés JSON en double et les fichiers de plus de 64 Mio. Les deux jeux d’octets doivent concorder et chaque fichier lu est repris dans l’index. Le champ `plan_sha256` est calculé séparément sur `plan.pack(plan.plan())`, sans LF terminal.

| Clés de l’index | Description |
| --- | --- |
| `plan_sha256`, `scope`, `campaign` | Plan ci-dessus, valeur attendue `approved-lab-only`, identifiant de campagne |
| `cluster_uid`, `namespace_uid`, `nodes` | Identités racines du cluster, de la cible et des deux nœuds dans l’ordre retenu |
| `image`, `engines`, `nv_images` | Référence applicative commune par digest, empreintes hexadécimales des versions TRG32 et NeuVector sous ces deux clés, digests `controller` et `enforcer` comme en précontrôle |
| `decision_key`, `source_key`, `backend` | Clés publiques en Base64 standard et même backend de décision B ou C sur les 16 bras |
| `arms` | Liste ordonnée de 16 entrées `{id,files}`. Chaque valeur de `files` associe un nom relatif dans le sous-dossier du bras à son SHA-256 hexadécimal |

Chaque bras conserve `evidence.json`, `controller.jsonl`, les six journaux `{main,replacement}-{client,target,witness}.jsonl` et, pour NeuVector seul, `adapter.jsonl`. Terminer toutes les lignes JSONL par LF. Ne pas entreposer de clé privée, en-tête d’accès, URL de connexion ou secret dans ces fichiers. Les identifiants de nœuds, IP et UID des originaux restent privés.

### Objet evidence.json

* `id`, `campaign`, `engine_sha256`, `exclusive` booléen établi par le contrôle indépendant du coordinateur. Le scellé doit rattacher le reçu d’exclusivité. Ne pas émettre `true` en cas d’incertitude. Les images et les versions sont recoupées avant l’acquisition avec les processus réellement observés.
* `config` correspond exactement au type [fence32.Config](../controller/fence32/fence.go). `scope_sha256` est le hash recomposé dans l’ordre Go. Chaque bras exige des UID d’ATA et de Deployment neufs. `replace_request_ns` est le début UTC de la demande de recréation.
* `readiness` contient les deux snapshots décrits précédemment, moins de 60 s avant la première fenêtre et moins de 60 s après la seconde. Les identités et conteneurs des Enforcers et contrôleurs doivent rester les mêmes.
* `events` est la liste de trois pointeurs documentés vers les décisions, dans l’ordre `withdraw`, `replacement`, `restore`. Chaque objet contient les champs du marqueur [trg31_decision](../../trg-3-1-ebpf-enforcement/lecture/controller/trace31.go) inchangés, plus `action`, `request_ns` pour les demandes de retrait et de rétablissement, et `proof`. La recréation peut référencer la même génération de retrait. Ne pas créer un second marqueur. `proof` contient les octets Go exacts de `record` sous forme de chaîne, `signature`, `journal_uid`, `journal_rv`, `anchor` identique au record relu dans l’ancre, `anchor_rv`, `payload_b64`, `source_signature`. Les marqueurs choisis sont rapprochés de la trace des [CAS du journal](../controller/state32.go).
* `controller.jsonl` conserve, depuis l’amorçage de cette instance en génération 1 et jusqu’à la fin, les marqueurs `trg31_decision` et `trg32_journal_commit` dans leur ordre d’émission réel. Une écriture conflictuelle, une ligne absente, une discontinuité de bail ou de resourceVersion empêche la comparaison. Conserver la sortie d’origine et les incidents séparément. `adapter.jsonl` reçoit le flux intact de `append_durable` sur les bras concernés.
* `main`, `replacement` ont la structure ci-dessous. `cost_scope` épingle le périmètre des processus des deux fenêtres.

### Chaque fenêtre

| Champ | Éléments requis |
| --- | --- |
| `plan` | [Plan natif](../../trg-3-1-ebpf-enforcement/lecture/verifier/evidence.py) de 80 s avec `run` égal à l’identifiant du bras suivi de `-main` ou `-replacement`, `namespace` égal à celui de la cible et les trois `peers` |
| `members` | Pour chacun de `client,target,witness`, conserver `name,uid,node,ip,namespace,image,image_id,container,restart_count,ready_ns,alive_until_ns`. `container` est l’identifiant hexadécimal complet sans préfixe. L’image doit être le manifeste exécuté au digest commun. En cas d’index OCI et de digest fils différents, ce profil refuse la comparaison |
| `target_pod`, `owner` | GET du Pod cible et dictionnaire de ses `replicaset,deployment,assessment` lus comme dans LiveReader. Étiquettes `trg32.io/trial` égale à l’id et `trg32.io/role=target`. Garder aussi le sélecteur `trg31.io/target` normatif |
| `observations` | 161 enregistrements à 500 ms, `seq` de 0 à 160, `pods` par rôle. Pour chacun, `before_ns,after_ns,code,rv,ready,running,deleting,restart_count,uid,node,container,image_id,ip` issus des GET d’observation indépendants |
| `clocks` | Deux domaines dans l’ordre `nodes`. Chacun contient le `boot` et les `samples` horodatés toutes les 250 ms. La lecture 480 termine 120 s de préqualification dans la seconde précédant le début. Continuer jusqu’à la fin des 80 s. Si les séries se recouvrent, rattacher les mêmes lectures originales |
| `exchanges` | 12 échanges dans les 10 s avant et 12 dans les 10 s après, chacun `[avant_nœud0,instant_nœud1,après_nœud0]`. Chaque horodatage de sonde ou de synchronisation est un objet `{lo,utc,hi}` en ns entières. Vérifier tout l’intervalle d’offset, sans sélection du meilleur cas |
| `resources` | 81 instantanés horodatés à 1 Hz décrits ci-dessous |

La supervision et les accès à l’API résident hors du réseau de la cible. Les sondes reçoivent chacune `TRG31_ROLE`, `TRG31_NAMESPACE` commun, `POD_UID`, `POD_IP`, `NODE_NAME` et le même plan de la fenêtre. La seconde fenêtre doit être préparée sur l’UID de remplacement sans rouvrir silencieusement les sessions de la première.

### Coûts

`cost_scope` associe chaque `process_sha256` unique à `{kind,unit,container_sha256}`. Identifier l’instance par le hash du boot, du PID et de l’instant de création réel. Le conteneur est le SHA-256 de la chaîne complète `containerd://…`. Les unités `decision`, `agent` (TRG C), `controller` et `enforcer` (NeuVector) ont le type `engine`. L’unité `adapter` est le seul processus du pont NeuVector et a le type `adapter`. Les deux bras incluent le coût du décideur. Vérifier les processus de chaque conteneur hors bande. Pour NeuVector, les deux Enforcers et tous les contrôleurs actifs sont requis. Les composants de gestion non concernés et la charge commune du CNI géré restent hors périmètre. Les coûts des démons partagés incluent leur activité de fond.

[sampling.py](sampling.py) expose `current()` pour le processus Linux du pont et `sample(start_ns,read,emit)` à exécuter dans un thread indépendant. Le rappel `read()` doit rendre la liste fraîche des mesures autorisées, dont celle du pont dans son processus dédié. `emit` persiste `{seq,utc_ns,processes}`. Chaque entrée de `processes` donne `process_sha256,kind,cpu_ns,rss_bytes`. Refuser les valeurs périmées, un cumul CPU remis à zéro, un RSS indisponible ou une couverture de processus incertaine. Le working set de metrics-server seul n’est pas une mesure de RSS. Ne pas cumuler un cgroup parent et ses enfants.

Le temps CPU est la variation des compteurs cumulés sur la fenêtre. Le pic mémoire est le maximum des sommes de RSS contemporaines. La mémoire partagée peut apparaître plusieurs fois. Les coûts par appel de l’adaptateur sont déjà inclus dans le total et ne doivent pas y être ajoutés. Les attentes entre fenêtres et les phases d’installation sont exclues des deux totaux de 80 s. Le temps propre de la commande de remise en quarantaine à la recréation est consigné séparément.

## Lecture des tableaux

Le code de sortie 0 atteste la cohérence du jeu complet selon le contrat. Les échecs scientifiques et les censures sont conservés. Une erreur de schéma, de signature, d’ordre, de chronologie, de mesure ou de filiation retourne 3. Ne rien publier à partir d’un répertoire partiel. Conserver les pièces incomplètes pour diagnostic.

* `arms.csv` conserve les numérateurs et dénominateurs du témoin, les issues, les chronologies par direction et type de TCP, les observations à la recréation, les délais de rétablissement et les coûts. Les colonnes `*_responses` incluent les réponses tardives rapprochées d’un envoi, `*_on_time` celles dont l’issue du client vaut `ok`. Les `*_event_to_patch_ns` sont relatifs au marqueur de décision référencé, éventuellement ancien pour la recréation. `before_patch` indique si une perte stable est antérieure à la commande au-delà de l’incertitude.
* `pairs.csv` exprime les différences NeuVector moins TRG 3.2 par paire. Les bornes de contraste intègrent deux fois l’incertitude logique de 5 ms, sans prétendre former un intervalle de confiance. Les mesures manquantes ou censurées donnent `NA`. Une paire dont un témoin est défaillant ou un bras indéterminé ne produit pas d’écart comparatif. Le coût du seul pont est conservé séparément.

`observed` signifie qu’une perte maintenue est observée, avec début dans la première seconde et suivi exploitable. Le temps de confirmation est distinct. `failed` conserve une violation tardive établie ou une fuite sous retrait sur le Pod recréé. `inconclusive` couvre notamment les fermetures non probantes, les fenêtres aux frontières incertaines et les témoins perdus. `late_recovery` et `censored` séparent confirmation tardive et absence de confirmation de la reprise à la dernière observation.
