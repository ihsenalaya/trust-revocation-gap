# Retrait signé et admission par digest

## Origine de la décision

Le scénario rejoue une **décision d’autorisation du laboratoire** concernant CVE-2025-1974. Sa source est indépendante des signatures OCI. Un retrait ne modifie ni l’index publié, ni la signature de son éditeur. Une vérification externe des signatures avant et après le retrait reste indispensable pour établir leur persistance. Le logiciel Go de ce dossier ne lance ni scanner ni requête de vulnérabilité. Il ne valide pas les signatures OCI lui-même.

Les quatre empreintes de `inspected.sha256` se rapportent aux sources de référence de l’opérateur à la révision 796b068.

* `internal/collector/vulnerability.go`, `Collect`, `queryOSV` et `fetchOSVSeverity`. Après inventaire des paquets, la requête groupée OSV fournit les identifiants. Le détail par identifiant fournit `database_specific.severity`. Une sévérité CRITICAL donne UNTRUSTED. Des résultats sans criticité confirmée donnent DEGRADED, y compris si la consultation du détail échoue. Aucun résultat donne TRUSTED. L’erreur de requête groupée est une erreur de collecte. Le test de présence de la clé NVD ne suffit pas à démontrer un enrichissement NVD.
* `internal/policy/engine.go`, `Decide`. UNTRUSTED passe par `OnUntrusted`. Un retrait explicite passe par REVOKED et `OnRevoked`. `TestRuleActions` vérifie les deux branches avec des actions différentes.
* `internal/controller/artifacttrustassessment_controller.go`, `Reconcile`. La transition du composite déclenche l’action, puis le statut enregistre la tentative même si l’application a échoué.
* `internal/enforcement/actions.go`, `Apply`. La quarantaine historique pose un label de Pod et crée une NetworkPolicy dont la sélection repose sur ce label. Le traitement de AlreadyExists ne vérifie pas la spécification de l’objet préexistant. L’éviction abaisse d’abord le nombre de répliques. Ces deux mécanismes ne procurent pas le ciblage demandé ici.

La variante BG conserve la CRD, les types, `trust.Source.Appraise`, `trust.CompositeWithExplanation` et `policy.Decide` d’origine. Elle fournit sa propre boucle de publication, sans appel à `actions.go`. Sa quarantaine signifie une consigne ciblée pour la garde et l’agent. Elle ne modifie ni Deployment ni réplique, ne révoque pas Green et ne manipule pas le routage. La preuve d’isolement appartient aux observateurs du réseau. L’installateur doit interdire la coexistence d’un autre réconciliateur sur ces ATA.

## Hypothèses et préparation

1. Un essai utilise un espace de travail neuf `trg31-bg`, un identifiant unique et une nouvelle paire de clés. L’autorité hors cluster garde la graine Ed25519 de 32 octets dans un fichier ordinaire privé, mode 0600. Seule la clé publique brute encodée en base64 parvient au contrôleur et à la garde. Le système doit maîtriser les horloges, l’accès aux nœuds, le serveur d’API, les comptes de service, les permissions et tous les auteurs d’objets dans les espaces dédiés. Empêcher les auteurs non autorisés de créer des ReplicaSets/Pods ou d’accéder aux sous-ressources sensibles.
2. `render.py` fournit `render(config)` et `gate(config)` sans accès au cluster. Le rendu exige cinq digests distincts, les deux références de manifeste linux/amd64 fixées par `main.go`, les trois images locales épinglées `control`, `agent`, `bench`, la clé publique `key`, le certificat racine `guard_ca` encodé en base64, `run` et `arm` R ou E. Il ne valide pas la chaîne X.509. L’installateur fournit le Secret `guard-tls` dans `trg31-bg-system` avec le SAN `guard.trg31-bg-system.svc`. La garde écoute en TLS 1.3 sur 8443, derrière le Service interne 443. Sonde TCP puis test fonctionnel obligatoire. Installer la ValidatingWebhookConfiguration de garde après sa disponibilité et contrôler son activation avant montée en charge.
3. Les Roles dans `trg31-bg` ne donnent au webhook que GET. Le contrôleur lit les deux ATA, Deployments, Services de validation et cinq ConfigMaps identifiés. Il peut mettre à jour les statuts ATA et les quatre publications. Le droit CREATE de ConfigMaps est limité au namespace, sans filtrage de nom possible par ce Role. Réserver ces noms, interdire les écritures concurrentes et séparer les droits de l’émetteur sur `trg31-rule`. Interdire aux SA Blue et Green toute réécriture de ces objets. L’accès partagé aux secrets TLS du banc impose une limite forte face à une compromission. Employer uniquement des identités et secrets jetables.
4. Commencer les Deployments `blue` et `green` à zéro réplique. Le nom de la couleur désigne aussi le SA et l’ATA. `spec.artifactRef` est l’image exacte par digest, `workload` désigne le Deployment dans `trg31-bg`, source unique `ControlledEvidence`, plafonds de 12 s et 24 s, `onRevoked: quarantine`. Voir la fixture `sample` de `integration_test.go`. Utiliser `trg31.io/target` par couleur pour le sélecteur, en plus des labels communs. Les Services `blue-validation` et `green-validation` sont ClusterIP TCP 443 vers 8443, sans publication des endpoints non prêts. Le conteneur `controller` appelle explicitement `/nginx-ingress-controller`, avec certificat et clé montés en lecture seule depuis un Secret et options de validation vérifiées dans `guard.go`. Jeton de SA activé explicitement. Les SA proxy et backend doivent avoir le jeton désactivé.
5. Pour Blue uniquement, ajouter l’init `gate(config)` et le volume `gate` de type hostPath `/run/trg31-gates` monté en lecture seule dans l’init. Sur le nœud, répertoire root 0755 sans autre écrivain que l’agent. L’init utilise l’image `control` avec ENTRYPOINT `/trg-bg` et l’argument `gate`. Il vérifie un fichier récent pour le seul UID du Pod, écrit par l’agent après vérification des attaches. Il échoue après 60 s sans preuve. Le contrôle n’atteste aucun filtrage réel en R.

## Contrat et temporalité

La commande privée `trg-bg issue SCOPE.json seed.ed25519 MODE` émet sur stdout un ConfigMap `trg31-rule`. Le JSON SCOPE suit cette structure, avec valeurs d’exemple à remplacer.

```json
{
  "run": "run-unique",
  "namespace": "trg31-bg",
  "blue": {"image":"MANIFEST_LINUX_AMD64_A", "deploymentUID":"DA", "assessmentUID":"AA", "serviceUID":"SA"},
  "green":{"image":"MANIFEST_LINUX_AMD64_B", "deploymentUID":"DB", "assessmentUID":"AB", "serviceUID":"SB"},
  "attestationSHA256":"EMPREINTE_HEXADECIMALE_64",
  "drainAllowed":true
}
```

`serviceUID` désigne le Service de validation. L’attestation externe lie a minima ces références, les empreintes des configurations attendues, les vérifications de provenance et la dérogation autorisée pour le run. L’autorité doit en vérifier le contenu. Le consommateur Go vérifie sa référence signée, l’identité et les paramètres des objets API au moment de la lecture. Il n’inspecte ni les fichiers effectifs des processus, ni le trafic. Vérifier séparément la disponibilité des webhooks et leur configuration effective avant d’autoriser le drainage. Les données de portée restent identiques lors des renouvellements. En cas de doute, l’autorité doit demander `full`.

Le message signé en JSON canonique Go (`rule.go`) lie le schéma `trg31-bg-advisory/v1`, l’avis, le composant, v1.12.0, v1.12.1, la portée, le mode, la génération Unix en microsecondes, l’émission et l’expiration à 12 s. `data.payload` et `data.signature` sont en base64. L’émetteur doit interdire tout recul d’horloge, assurer la croissance stricte des générations, conserver l’UID de la source, lire sa resourceVersion et publier par mise à jour conditionnelle. Renouveler par une nouvelle autorisation après contrôle, par exemple toutes les quatre secondes.

* `prepare` ouvre la phase préparatoire TRUSTED pour les deux couleurs. Attendre la confirmation des deux publications avant d’augmenter le nombre de répliques.
* `drain` retire Blue sans retirer Green. La consigne sélective exige une autorisation explicite ainsi qu’une publication antérieure confirmée, encore valide. Un retrait sans ces conditions aboutit à l’isolement complet ou au rejet en cas de preuve invalide. Un avis mal signé ne saurait autoriser un changement d’état.
* `full` commande le refus intégral. La première révocation persiste, même après redémarrage du client. Une nouvelle préparation, un ancien message ou une nouvelle demande de drainage ne rétablissent pas Blue. Seule la progression vers `full` peut remplacer une décision de retrait et elle conserve ses bornes. Le coordinateur doit demander `full` au plus tôt selon le protocole. La borne API de secours à +14 s est absolue, sans prolongation. La limite effective dépend de l’agent, de l’horloge et des contrôles du banc.

Le contrôleur utilise des lectures directes de l’API sans informer. Chaque boucle monocouleur attend 250 ms après succès puis double le délai en cas d’erreur, sans dépasser 2 s. Les écritures portent la resourceVersion lue sur chaque objet. Le retrait terminal s’appuie sur la conservation de l’ancre, de la source, du statut et de l’identité de l’essai. Un effacement administratif complet ou un retour arrière du serveur etcd dépasse ce modèle.

L’ordre de publication est le suivant.

1. `trg31-anchor-<couleur>` contient `data.record`. Le JSON conserve la preuve signée, la génération, le binding par UID, le hash de portée et de spécification, l’état, l’émission, la décision, l’expiration, `Withdrawn`, `DrainUntil` et `Isolation`. **T0** se situe entre les deux lectures de temps encadrant la première écriture acquittée de l’ancre Blue REVOKED. `anchor_commit` enregistre les UTC en ns, chacune entre deux lectures CLOCK_MONOTONIC, l’UID, la RV et `ack`. En présence d’une réponse perdue après écriture, conserver l’ambiguïté jusqu’à son rapprochement. L’instant de confirmation par relecture est distinct. La borne UTC basse fixe `withdrawnAt`.
2. `trg31-decision-<couleur>` publie successivement `pending` et `applied` dans `operational`. Les autres champs sont `assessmentUID`, `workloadUID`, `image`, `backend`, `generation`, `state`, `decidedAt`, `expiresAt`, `withdrawnAt`, `drainUntil` et `isolation`. Les valeurs sont des chaînes. Les deux ConfigMaps portent les labels `trg31.io/target`, `trg31.io/workload`, `trg31.io/assessment` et `trg31.io/manager=controller31`.
3. Le statut ATA confirme la génération avec `TRG31Applied`. Les écritures ne constituent pas une transaction distribuée. Un intervalle de divergence, y compris au renouvellement, peut entraîner des refus conservateurs. Mesurer ces indisponibilités. La garde vérifie à nouveau les RV avant réponse sans pouvoir rendre atomiques sa dernière lecture et l’écriture finale d’un Pod par l’API.

La garde est identique en R et E. Pour les créations, elle contrôle l’émetteur, le SA, le parent ReplicaSet puis Deployment par UID, le sélecteur, la commande, l’image résolue et les conditions du rôle. Les couleurs exigent une preuve fraîche, une ancre correspondante, un canal confirmé et le statut correspondant. L’application témoin proxy ou backend utilise son image dédiée et sa propre commande. Les mises à jour de Pods ne peuvent modifier spécification, propriétaire ou labels. La garde n’arrête pas un processus déjà lancé. L’interdiction concerne les nouveaux Pods du namespace, sans prétention de couverture d’autres clusters ou d’un démarrage direct sur l’hôte.

## Contrôle local reproductible

Prérequis Linux amd64, Go 1.27.5, cache des modules préchargé, répertoire temporaire privé et assets envtest Kubernetes 1.29.0 dont les empreintes sont vérifiées dans `build.sh`. `OP` désigne le répertoire opérateur de référence en lecture seule. Définir `GOCACHE`, `TMPDIR` et `KUBEBUILDER_ASSETS`. Utiliser des dossiers de sortie privés neufs.

```sh
bash build.sh "$OP" "$TMPDIR/unit" build
bash build.sh "$OP" "$TMPDIR/loop" envtest
python3 -I -B audit.py "$TMPDIR/loop/console.log" "$TMPDIR/replay.json"
python3 -I -B audit.py "$TMPDIR/replay.json"
python3 -I -B audit.py envtest.json
python3 -I -B test_render.py
```

`build.sh` copie uniquement les entrées épinglées, désactive l’usage d’un cluster existant et préserve le journal et les empreintes de démarrage. Les horloges, UID, RV et clés aléatoires changent à chaque exécution. Le journal public filtré `envtest.json` permet de contrôler l’ordre et les bornes. Il ne contient pas les UID ni les secrets. Le contrôle des signatures se fait dans le test Go, sur une paire éphémère. Le seul rejeu du JSON ne peut le répéter.

| Étape logicielle | Observation | SHA-256 du journal privé |
|---|---|---|
| Compilation 1 | Échec de compilation par collision de noms | `eb7793b638cb4c9a618d0331bc8c0a57ac6a963583e0bd1c8c5dda72141a8368` |
| Compilation 2 | Méthode renommée, trois tests unitaires réussis | `5a0c0be261ea75bb00993fba3f8854e18b349bf9ca77acb8d321b6e7ab047f93` |
| envtest 1 | Délai de création d’ATA dépassé avant toute décision | `5ff97672557eeda5c0007074d9d32f98f8e27139cd7259b4496292b3f10ec2f0` |
| envtest 2 | Après 3 s d’attente d’initialisation de la CRD, succès en 10,04 s | `18a564c5829fd7f1f4bdddbaef76c10430bcb5e13e7359a265baa261ab7214da` |

L’exécutable statique porte l’empreinte `830dad838cb9dce9d756614ecd00a91edab58253b5b084fab2984a71488dc6c1`. Seul le fichier de test d’intégration a été ajouté après cette compilation.

Le test d’intégration E utilise un véritable couple API/etcd sur boucle locale, avec zéro nœud et zéro Pod créé. Le statut initial TRUSTED des deux couleurs est confirmé à 1798581733484890400 ns UTC. Trois erreurs d’écriture 409, 429 et 503 sont injectées **dans le client** avant envoi. Le retrait Blue est persisté dans l’intervalle UTC [1798581733694536884, 1798581733698711109] ns et relu à 1798581733812383039 ns. Le renouvellement du drainage conserve la même borne. Le passage à full, le remplacement du client, le rejeu de la preuve initiale et une nouvelle préparation ne restaurent pas Blue. Green reste TRUSTED aux contrôles. L’attestation du scénario logiciel est synthétique.

Les 15 AdmissionReview sont envoyées directement en TLS au handler de test. Quatre sont admises, onze refusées dont sept pour autorisation, trois pour spécification et une pour filiation. Les deux tests Python du rendu portent sur R et E. Ces contrôles n’exercent pas la délégation réelle de l’API à un webhook, l’application du RBAC en situation, le démarrage de l’init, les mécanismes réseau, l’acheminement d’Ingress ou la continuité client.

