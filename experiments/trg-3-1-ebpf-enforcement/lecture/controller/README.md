# Contrôleur Go TRG 3.1

## Reproduction hors cluster

Linux, Go local, modules de `operator/go.sum` déjà disponibles, GNU patch, client Kubernetes v0.29.0 et controller-runtime v0.17.0. Aucun téléchargement, aucune commande Kubernetes. À partir du sous-répertoire `operator` de la référence `796b068`, fournir un chemin de sortie neuf hors des sources et une copie de travail temporaire. Par exemple depuis ce répertoire avec `OP` et `SORTIE` déjà définis :

```sh
GOMAXPROCS=2 GOMEMLIMIT=750MiB bash build.sh "$OP" "$SORTIE/BC"
```

Le script vérifie les empreintes des fichiers listés dans `base.sha256`, les recopie dans trois répertoires temporaires neufs, applique chaque diff avec une tolérance nulle et vérifie à nouveau la base avant transformation. Le module de test du faux client utilise aussi `json-patch` v4, présent dans les sommes d'origine, ajouté uniquement dans les copies après compilation. Les trois binaires statiques utilisent le même compilateur avec `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false` et `-ldflags="-s -w"`. Les originaux restent intacts.

| Sortie | Variante | Domaine |
|---|---|---|
| `A` | Code original, sans observation supplémentaire | Référence logicielle seulement. Le gestionnaire historique surveille toutes les namespaces. Ne pas l'utiliser comme cible de mesure dans un cluster partagé. |
| `A-t0` | `observation.patch` et `trace31.go` | Anciennes actions, planification et mise en cache. Restriction du cache, de l'ATA, du Deployment et de l'image. Le GET déjà effectué pour la génération fournit aussi l'UID du Deployment. |
| `BC` ou nom demandé | `integration.patch`, `trace31.go`, `metrics31.go`, `trg31.go`, `trg31_effects.go` | Configuration B ou C, client direct, contrôle périodique. Les composants d'admission et de protection locale sont séparés. |

Sur A et A-t0, `comparison_test.go` appelle le vrai `Reconcile` avec quatre preuves signées dans le processus. Le script compare octet pour octet les quatre lignes état, action et nombre de répliques. `observation_test.go` refuse toute lecture sur demande hors périmètre. Ce test n'établit ni égalité de performances ni équivalence générale. La sonde écrit de façon synchrone et peut modifier la latence. Conserver les deux binaires et leurs empreintes. Ne jamais agréger ces mesures avec un A non instrumenté comme si la sonde était neutre.

## Configuration et droits

Le domaine expérimental est un seul opérateur et un seul worker de réconciliation par namespace isolée. Aucun autre écrivain pour les ConfigMaps de décision et d'ancrage. Le lanceur protège également l'ATA, la clé de confiance et les identités de service. Paramètres communs à A-t0, B et C :

- `TRG31_BACKEND` vaut `A` avec A-t0, `B` ou `C` avec BC. Configuration manquante ou inconnue refusée.
- `TRG31_NAMESPACE=trg31-protected`, `TRG31_ASSESSMENT` nom de l'ArtifactTrustAssessment, `TRG31_IMAGE` référence exacte avec `@sha256:` et 64 chiffres hexadécimaux, `TRG31_WORKLOAD` nom du Deployment.
- `TRG31_CILIUM=1` active le refus explicite dans B et C. Valeur `0` ou absente pour l'essai sans Cilium. Un changement de mode sur un ancrage existant est refusé.
- `--metrics-bind-address=0.0.0.0:18080 --metrics-secure=false --health-probe-bind-address=0.0.0.0:18081 --max-concurrent-reconciles=1 --leader-elect=false`. Routes HTTP `/metrics`, `/healthz` et `/readyz`. Restreindre l'accès au réseau de supervision. La santé du processus ne garantit aucune convergence.

Pour B/C, créer d'abord à zéro le Deployment du test avec le label `trg31.io/target` égal à son nom dans le sélecteur et le modèle, sans expression de sélection. Un seul conteneur `app` avec la référence exacte. L'init `trg31-gate` appartient à C. L'admission impose en plus les propriétés de sécurité, le montage et l'image de l'init. ATA de même namespace, `spec.workload.kind=Deployment`, nom et namespace exacts, `spec.artifactRef` identique, `spec.sources` limité à `ControlledEvidence`, `degradedCeiling=12s`, `untrustedCeiling=24s`, `stalenessBudget=1s`, criticité `High`, `enforcementPolicy.onRevoked` égal à `evict` ou `quarantine`, `onDegraded` et `onUntrusted` égaux à `quarantine`. A conserve les cinq actions historiques. B/C restreignent volontairement le contrat et refusent les autres combinaisons. Pas de modification de CRD.

Role limité à la namespace protégée. Ne jamais conférer à la charge un accès d'écriture sur le canal.

| Ressource | A-t0 | B/C |
|---|---|---|
| ATA / statut | get,list,watch / update | get / update |
| ConfigMaps | get,list,watch | get,create,update |
| Deployments | get,list,watch,patch | get,patch |
| ReplicaSets | aucun | list |
| Pods et pods/eviction | get,list,watch,patch / create | list / create |
| NetworkPolicies | create | get,create,update,delete |
| CiliumNetworkPolicies | aucun | mêmes droits que NetworkPolicies si activé |
| Events | create,patch | aucun |

Réserver les créations de ConfigMaps et de politiques au contrôleur dans ce périmètre via l'admission ou l'isolement de la namespace. Une règle RBAC avec `resourceNames` ne limite pas à elle seule une création. L'administrateur distinct provisionne `trustgap-controlled-evidence` avec `baseURL` et `trustedPublicKeyB64`. Les hôtes de contrôle, le serveur d'API et les administrateurs autorisés restent de confiance.

## Preuves et décisions

Le collecteur `ControlledEvidenceCollector.Collect` d'origine effectue la requête GET et vérifie la signature Ed25519 sur les octets transmis, la clé épinglée, le SHA-256 et la correspondance avec le contenu présenté. Un crochet optionnel expose les métadonnées de cette même réponse. Seul un retour réussi est traité. B/C imposent en plus sujet égal à l'image, version positive strictement croissante pour une nouvelle décision et `issued_at` RFC3339Nano croissant, non futur. La clé reste épinglée après la première preuve. La source, sa véracité, la conservation de la séquence et la synchronisation UTC sont des hypothèses. Cette expérience n'atteste aucune signature d'image, provenance de compilation, SBOM, vulnérabilité ou identité réseau.

Le chemin natif `Source.Appraise`, `CompositeWithExplanation` et `policy.Decide` reçoit le temps signé. La nouvelle politique de fraîcheur limite le bail à la première des échéances `issued_at + 12 s` et `issued_at + degradedCeiling`. Publier une nouvelle preuve autorisante toutes les quatre secondes pendant le témoin. Après révocation, arrêter ces renouvellements. Une relecture identique, signée et vérifiée, maintient une autorisation déjà appliquée dans sa fenêtre initiale. Elle ne la prolonge jamais. Sans preuve valide, `Unknown` impose la quarantaine conservatoire. Une révocation connue demeure bloquante en cas de panne, de preuve ancienne ou d'échec de nouvelle autorisation. La sortie exige une nouvelle preuve explicite et fraîche. Le contrôleur ne remonte jamais les répliques.

Le contenu de `trg31-anchor.data.record` est un JSON de type `record31`. Il fixe les UID, l'image, le backend, l'empreinte ATA/sélecteur/modèle, la plus haute version acceptée, les temps, la clé épinglée et la décision. Les annotations mémorisent les UID des politiques. L'ancrage sans propriétaire Kubernetes survit à la suppression de l'ATA. Son absence avec canal, statut observé ou répliques non nulles interdit l'initialisation. La perte simultanée de tout l'état durable et des objets d'origine est hors modèle. Une nouvelle campagne doit alors recevoir une nouvelle identité et une procédure de réinitialisation contrôlée.

Le canal `trg31-decision.data` contient uniquement des chaînes :

| Champ | Sens |
|---|---|
| `assessmentUID`, `workloadUID`, `image`, `backend` | Identités exigées en lecture directe |
| `generation` | Entier uint64 décimal non nul. Réservation durable avant les effets et sans recyclage lors d'une reprise normale |
| `state` | `TRUSTED`, `REVOKED`, `Unknown`, `DEGRADED` ou `UNTRUSTED` |
| `decidedAt`, `expiresAt` | UTC RFC3339Nano. L'expiration ne lève jamais un refus |
| `operational` | `pending` pendant une action, `failed` si incomplète ou erronée, `applied` pour convergence constatée à l'API |

L'écriture de l'ancrage précède la publication en attente, les effets, l'état opérationnel puis le statut ATA. Les ressources utilisent leur resourceVersion. La condition `TRG31Applied` doit correspondre à la génération via le message `generation=N operational=applied` et à la génération de spécification de l'ATA. L'admission relit et recoupe les deux ConfigMaps et le statut, ainsi que l'UID de chaque propriétaire. Un échec de statut est donc distinct d'une action échouée. L'orchestrateur attend cette concordance avant de demander une ou deux répliques. Les requêtes directes successives ne forment pas une transaction distribuée.

## Convergence et limites

Chaque passage relit directement l'ATA, le Deployment, le contrôle d'identité et la chaîne Pod → ReplicaSet → Deployment. Le contrôleur vérifie l'UID, le modèle, le sélecteur et l'image avant l'action, puis l'état observé. La boucle est séquentielle. Elle attend une seconde après succès et, sur erreurs consécutives, 250 ms, 500 ms, 1 s, 2 s puis 4 s au maximum. Chaque passage est borné par un contexte de 10 s, la source par 2 s et les appels API par 3 s. Ces bornes de requête ne garantissent pas la disponibilité du serveur ou une limite de temps universelle pour la révocation. Les erreurs 409, 429 et 503 déclenchent un nouveau passage avec relecture.

La NetworkPolicy `trustgap-quarantine-<workload>` couvre ingress et egress de l'identité stable sans règle de permission. En complément, `trg31-deny-<workload>` au format `cilium.io/v2` exige exactement `endpointSelector.matchLabels` sur le même label et deux refus explicites `ingressDeny/fromEntities=all` et `egressDeny/toEntities=all`. Toute permission concurrente peut limiter l'effet d'une NetworkPolicy additive. Un test en mémoire ne démontre ni l'acceptation de la CRD avec ses valeurs par défaut, ni la réalisation datapath, ni la coupure de sessions existantes. Ces trois points requièrent des observations distinctes sur cible autorisée.

Une politique existante doit avoir le propriétaire ATA attendu avec son UID, les labels réservés et l'UID épinglé lorsqu'il existe. Un `AlreadyExists` impose une relecture. Après perte d'un acquittement de création, seul un objet déjà exactement conforme et doté de la filiation complète peut être rattaché dans le sens du refus. Une dérive de spécification sur une politique possédée et épinglée est corrigée et relue. Une politique étrangère est laissée intacte. La libération supprime seulement les politiques reconnues, conformes et épinglées, avec préconditions UID et RV suivies d'un GET. En cas d'échec partiel il n'y a pas d'atomicité entre les deux politiques.

Pour `evict`, la mise à zéro native est protégée par la resourceVersion puis relue. L'API d'éviction reçoit des préconditions UID et RV. Un Pod déjà en suppression reste à observer. Un remplaçant bloque la convergence et sera traité au passage suivant, même si la décision n'a pas changé. Le contrôleur ne déduit d'un succès API ni l'arrêt d'un processus ni l'extinction d'une capacité de service. Si l'ATA ou le Deployment disparaissent ou changent d'identité, les mutations sont interrompues. Le garde doit refuser immédiatement l'admission. Dans cette situation, une disparition du contrôle d'admission ou du canal ne prouve rien sur un processus déjà lancé.

## Mesure et comparaison

Sur stdout, la sonde `event=trg31_decision` relève `utc_ns` entre deux lectures Linux CLOCK_MONOTONIC, `mono_before_ns` et `mono_after_ns`. Elle indique `assessmentUID`, `assessmentRV`, `workloadUID`, `generation`, `image`, `backend` et `state`. A-t0 émet aux transitions avant la sélection d'action et utilise un numéro séquentiel local au processus. Une lecture de Deployment échouée donne un UID vide à exclure des rapprochements. B/C émettent lors du calcul de toute nouvelle génération avant sa persistance. Une tentative échouée peut donc réémettre le même numéro. Recouper avec l'ancrage et le canal, dédoublonner les réservations non acquittées et ne pas fusionner plusieurs redémarrages de A-t0. `decidedAt` reste le temps utilisé pour l'évaluation de fraîcheur. Pour dater la décision calculée employer le point instrumenté. Les temps monotones de nœuds distincts ne se soustraient pas directement.

| Série Prometheus | Interprétation |
|---|---|
| `trg31_decisions_total{backend,state}` | Transitions A-t0 ou tentatives de génération B/C, y compris renouvellements |
| `trg31_trace_failures_total` | Erreurs de lecture d'horloge ou d'écriture |
| `trg31_operational{backend,operational}` | Une valeur active parmi pending, applied et failed pour la dernière opération observée sur le canal |
| `trg31_reconcile_duration_seconds{backend}` | Histogramme de durée B/C sans période d'attente |
| `trg31_reconcile_failures_total{backend}` | Passages B/C retournant une erreur, même après effets partiels |
| `trg31_queue_depth{backend}`, `trg31_backoff_seconds{backend}` | Un minuteur armé ou aucun, et délai additionnel de reprise B/C. Aucun nombre de requêtes concurrentes n'est inféré |
| `trustgap_reconcile_phase_duration_seconds{phase="reconcile_total"}`, `trustgap_collector_calls_total`, `workqueue_depth` | Instrumentation historique A et A-t0 |

## Contrôles effectués

`verification.txt` rapporte les essais Go sur les clients en mémoire de controller-runtime, dont 16 exécutions de tests de premier niveau et 37 sous-tests. Le serveur HTTP est remplacé par un transport en mémoire avec signature Ed25519 réelle et clé fraîche non exportée. Les 503, 429 et 409 sont des erreurs API typées injectées dans les méthodes du client, sans passage par un réseau. Le faux client ne reproduit pas l'admission, la validation de toutes les ressources, le garbage collector ni les délais de réplication. La comparaison A/A-t0 porte sur les quatre sorties observables du scénario. Aucun de ces contrôles ne constitue un essai d'efficacité réseau.

