# Conservation et reprise contrôlée sur Azure

Ces sources s’exécutent exclusivement sur Linux dans Azure. Aucun résultat n’est déduit de leur seule présence. La recette synthétique ne constitue ni une acquisition scientifique, ni un essai d’extension physique du disque. Séparer ses reçus des verdicts de campagne. Interdire tout contexte Kubernetes par défaut et tout téléchargement des données vers le poste.

## Identité et limites de confiance

* Deux comptes GPv2 distincts ont chacun un conteneur privé `evidence`. Le premier héberge également `state`. L’identité applicable doit pouvoir lire et créer les objets de preuve et lire, créer et mettre à jour les objets d’état. Les programmes n’emploient aucune permission de suppression ou d’énumération des Blobs. Vérifier séparément la protection contre une suppression par un administrateur. Les conditions de création du client ne constituent pas une politique WORM.
* Fournir `TRG_PRIMARY` et `TRG_SECONDARY` sous forme de noms de comptes simples, `AZURE_CLIENT_ID` de l’identité managée utilisateur et `TRG_CAMPAIGN` comme identifiant stable non secret. Les sources n’acceptent ni URL de compte, ni SAS, ni secret applicatif. Identifiants du stockage en ASCII, 1 à 127 caractères, lettres, chiffres et séparateurs `_`, `-`, `.` sans point final. Conserver la casse des versions.
* AKS utilise [Workload Identity](https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview) et la [fédération Entra](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow) via le jeton projeté. Vérifier l’émetteur OIDC du cluster, le sujet `system:serviceaccount:trg-aks-system:trg-collector` et l’audience AzureADTokenExchange. Le choix `wi` interdit tout repli sur l’identité d’un nœud. Les tests hors AKS utilisent [ACI Linux et IMDS](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-managed-identity) ou, en option, [Container Apps](https://learn.microsoft.com/en-us/azure/container-apps/managed-identity). L’adaptateur Container Apps n’accepte que le point local loopback ou link-local avec en-tête d’identité injecté. Les requêtes d’identité locales restent sur l’hôte. TLS ≥ 1.2 avec contrôle du certificat pour Entra, Blob, ARM et l’API Kubernetes. Aucune redirection HTTP.
* L’écriture [Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob) utilise Content-MD5 pour le transport et des [préconditions HTTP](https://learn.microsoft.com/en-us/rest/api/storageservices/specifying-conditional-headers-for-blob-service-operations). Chaque PUT acquitté doit porter `x-ms-request-server-encrypted: true`, chaque [Get Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/get-blob) réussi `x-ms-server-encrypted: true`. Les contenus sont compressés avant transfert. Le chiffrement au repos relève des services Azure Blob et [Disk SSE](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption). Aucun chiffrement applicatif supplémentaire, aucune clé client conservée.
* Collecteur unique, API et nœuds de confiance, identité à droits limités, horloges surveillées, image par digest, aucune autre application autorisée à écrire sur le disque, les préfixes ou le watchdog. Les deux comptes ne démontrent pas une indépendance de région, d’administrateur ou d’identité. Les SHA-256 permettent la comparaison aux références conservées séparément. Ils ne constituent pas une signature de provenance.

## Recette préalable

Python 3.12 standard avec certificats racines. Déployer les sources dans `/opt/trg/storage`. Un tmpfs `/dev/shm` de 8 Mio libres au minimum suffit pour les petites données du test. Aucun fichier de test ne doit être dirigé sur le disque système. Sur ACI Linux, après provisionnement et autorisation par le pilote, l’entrée est la suivante.

```sh
/bin/sh /opt/trg/storage/run_checks.sh /dev/shm/result.json
```

Le script produit les empreintes des huit sources appelées et les jalons des tests sans jetons ni URL. Il exige le succès des neuf tests de stockage et des quatre tests de registre avant la recette distante. `azure_probe.py` emploie trois segments synthétiques sous une tentative aléatoire. Il contrôle effectivement les deux comptes, le verrouillage conditionnel du canari et le conflit de révision sur l’état. Le mode hors ligne, l’accusé perdu après écriture et la corruption de lecture sont **injectés dans le client**. L’exposition des services eux-mêmes n’est pas perturbée. La réouverture recrée un écrivain depuis le journal dans le processus existant. La restauration reconstruit les octets à partir du compte B seul avec une empreinte connue. Le reçu JSON privé et stdout distinguent l’issue du test et la synthèse. Ne jamais présenter la simulation de panne comme une indisponibilité réelle de service.

Pour la variante Container Apps Job, définir `TRG_IDENTITY=aca` et appeler directement `python3 -I -B -S /opt/trg/storage/azure_probe.py /dev/shm/result.json` avec les mêmes identifiants. Le Job AKS facultatif `job.yaml` utilise le mode `wi`. Les tests complémentaires `python3 -I -B -S /opt/trg/storage/test_live.py` injectent des réponses synthétiques CSI, y compris expansion différée, montage non redimensionné, défaut d’écriture et pression critique avant interrogation réseau.

## Tampon CSI

Dimensionner avant création à partir des plus grandes données prévisibles, journal et métadonnées compris. En octets, prendre `max(64 × 2^30, 2 × TRG_LARGEST_BYTES + 3600 × TRG_PEAK_BPS)`. Cible conservatrice, réserve de 30 % de la capacité totale. Diviser par 0,70 puis arrondir au palier Standard SSD supérieur parmi les puissances de deux en Gio, de 64 à 32768. Le premier palier réellement admissible est 128 Gio. Le coût et les quotas de ce palier doivent être autorisés en amont.

```sh
cd /opt/trg/storage
python3 -I -B -S monitor.py size --largest-bytes "$TRG_LARGEST_BYTES" --peak-bps "$TRG_PEAK_BPS"
python3 -I -B -S render.py volume
python3 -I -B -S render.py deployment
```

Définir explicitement `TRG_GIB` à un palier autorisé au moins égal au résultat, `TRG_APPROVED_MAX_GIB=0` par défaut, `TRG_CLAIM=trg-buffer`, `TRG_IMAGE` par digest SHA-256, `TRG_PLAN_SHA256` sur les octets du JSONL d’origine, les comptes et la campagne, `AZURE_CLIENT_ID` et `AZURE_TENANT_ID`. Le rendu émet uniquement le YAML dans Azure. Utiliser les gardes globales d’identité et de budget avant application. Le namespace `trg-aks-system` doit déjà exister. Aucune création implicite du namespace ni prise de propriété d’une classe existante.

`volume.yaml` fixe [Azure Disk CSI](https://learn.microsoft.com/en-us/azure/aks/create-volume-azure-disk), StandardSSD_LRS, ReadWriteOnce, ext4, WaitForFirstConsumer, Retain et extension possible. `deployment.yaml` utilise le SA `trg-collector`, une réplique et Recreate. Le répertoire `/buffer` doit être un montage du PVC distinct du périphérique racine. `csi_check.py` s’exécute dans le collecteur sans charge active. Il relit les identités avant et après une écriture aléatoire de 64 Kio avec fsync et relecture. Le fichier de cette sonde est aussitôt retiré. Il vérifie l’association Pod, PVC, PV, classe, taille, accès, état des nœuds et montage. Avec `--arm-sse`, un [GET ARM du disque exact](https://learn.microsoft.com/en-us/rest/api/compute/disks/get?view=rest-compute-2026-03-02) exige le droit `Microsoft.Compute/disks/read` et vérifie aussi le chiffrement et la référence commerciale. Sans cette option, conserver à part une preuve ARM correspondant au SHA du handle en minuscules. Aucun essai physique d’extension ne peut être déduit de cette sonde.

Le processus `monitor.py serve` réalise un passage toutes les 60 s au mieux, avec occupation, inodes, débit d’entrée net, pression des nœuds, latence fsync/lecture, taille et longueur de file, écritures Blob acquittées, débit et non-2xx récents. Les non-2xx incluent les conflits de création légitimes et imposent une attente conservatrice. Une absence de données, un échec de vérification ou un relevé vieux de plus de 75 s interdit l’admission suivante. La projection additionne les octets déjà occupés, la prochaine plus grosse tranche et une heure au plus haut du pic spécifié ou de la croissance mesurée.

| Seuil sur octets ou inodes | Réaction |
|---|---|
| 60 %, prévision ≥ 75 % ou palier insuffisant | Réserver la prochaine frontière de bloc pour extension. L’API refuse les changements concurrents via test UID, resourceVersion et valeur antérieure. |
| 75 % | Accélérer la vidange du collecteur de 1 à 8 segments par passage, supprimer le délai entre transferts productifs et retenir la tranche suivante. |
| 85 % | Émettre le marqueur local d’interruption avant les lectures d’API, empêcher la poursuite et protéger les segments incomplets. La garde de production vérifie également ce seuil aux limites de chaque segment. |

Le PATCH ne devient possible qu’avec plafond explicite positif et attribution séparée de `expand-rbac.yaml` au seul PVC autorisé. Le surveillant ne demande pas d’extension pendant un bloc. La réouverture attend le même UID, la capacité PV/PVC, une taille effectivement montée supérieure à l’ancienne et cohérente avec le formatage, puis une nouvelle écriture relue. Si l’acquittement est ambigu, le verrou subsiste. Interdire toute nouvelle réduction de taille, tout formatage et tout effacement pour résoudre l’incident.

Si l’extension est indisponible ou dépasse le plafond, préparer `reserve.yaml` sous budget distinct. Valider la sauvegarde et `live.py boundary` entre deux tranches et deux blocs. Conserver les identifiants, les reçus de sauvegarde et l’ancien disque Retain. Arrêter l’ancien écrivain avant une nouvelle révision du Deployment avec `TRG_CLAIM=trg-reserve`. Contrôler à nouveau CSI, le registre distant, la double relecture et l’absence de reprise concurrente avant réarmement. En présence de segments incomplets, conserver le disque, relever la panne et s’abstenir de tout déplacement tant que les données ne sont pas protégées. Aucun mécanisme ne rattache ou ne supprime automatiquement l’ancien disque.

## Registre et orchestration

Le plan JSONL brut doit être épinglé par SHA-256. Les lignes portent les champs `id, version, famille, serie, version_source, question, temoin, mesure, verdict_attendu, stimulus, contrat, bloc, paire, ordre, tranche, source`. ID global unique, ordre séquentiel depuis 1 et tranches contiguës de une à trois unités. Le plan compressé doit tenir dans un objet de 5 Mio et sa taille brute est limitée à 32 Mio.

Le plan et les événements sont répliqués sous `evidence/trg/control/v1/<campaign>/`. Chaque événement candidat est écrit et relu dans les deux comptes avant publication de sa référence. Le seul engagement est la mise à jour conditionnelle du Blob `state/watchdog.json` dans le premier compte. Les candidats perdants restent inertes. Le verrou est un **bail logique par CAS ETag**. Aucun bail natif de l’API Lease Blob n’est acquis. Utiliser uniquement des auteurs coopératifs et cloisonnés.

| Champ du watchdog | Sens |
|---|---|
| `campaign`, `plan`, `total` | Identifiant stable, SHA-256 du plan et nombre d’unités |
| `utcLimit` | Borne externe absolue, jamais repoussée |
| `progressUTC`, `progress` | Date de la dernière progression et nombre d’unités closes avec pièces conservées, y compris défavorables. Initialement date de création et 0 |
| `leaseUTC` | Échéance de validité. Bail de 120 s pendant le calcul, réservation entre tranches de 600 s au plus |
| `stop`, `phase` | Arrêt explicite ou fermeture normale. `closed` est terminal |
| `head`, `seq`, `epoch`, `batch`, `active` | Référence du dernier événement engagé, séquence, génération, tranche courante et identité d’une éventuelle tentative |

Les dates sont fournies par Date de l’API Blob sous la forme UTC `YYYY-MM-DDTHH:MM:SSZ`. Renouveler par heartbeat bien avant l’échéance, toutes les 30 s par exemple. Une marge de 20 s est exigée pour démarrer une transition normale. Le heartbeat ne déplace jamais `progressUTC`. Une demande trop lente, un conflit, une réponse perdue ou un état ambigu imposent la relecture. Le bail ne tue pas une tâche déjà en cours. Le surveillant externe doit interrompre le calcul en cas d’expiration, de progression absente, d’état inconnu ou de dépassement de budget. Ne pas traiter les appels HTTPS comme une transaction distribuée atomique.

Dans le collecteur autorisé, utiliser un nouveau fichier de ticket privé par acquisition, uniquement sur tmpfs. `live.py` ajoute les contrôles du volume et de frontière au registre. Réserver les primitives homonymes plus basses de `orchestrate.py` aux tests du registre. Le surveillant externe est distinct de ces primitives.

```sh
cd /opt/trg/storage
python3 -I -B -S orchestrate.py init --plan "$PLAN" --limit "$UTC_LIMIT"
python3 -I -B -S live.py acquire --ticket /dev/shm/t1
python3 -I -B -S live.py claim --ticket /dev/shm/t1
python3 -I -B -S orchestrate.py heartbeat --ticket /dev/shm/t1
python3 -I -B -S live.py ingest --ticket /dev/shm/t1 --size "$BYTES" --sha256 "$SOURCE_HASH" < "$CLOUD_INPUT"
python3 -I -B -S live.py finish --ticket /dev/shm/t1 --attempt "$ATTEMPT" --manifest "$PIN" --verdict "$VERDICT"
python3 -I -B -S orchestrate.py status
```

`PLAN` pointe sur le JSONL vérifié dans Azure. `UTC_LIMIT` doit provenir de la garde de budget. `CLOUD_INPUT` représente un flux disponible sur un volume de données Azure du producteur. Pour les producteurs distants sur ce même banc, transmettre stdin par le canal exec TLS de l’API désignée par le pilote, sans pseudo-terminal ni transit sur le poste. Le producteur fournit indépendamment la longueur et le SHA-256. Employer l’identité de tentative de claim et l’empreinte de manifeste retournée par ingest. Les verdicts acceptés sont `favorable`, `defavorable`, `censure`, `inconclusif` et `invalide`. La valeur est celle du vérificateur de la famille concernée. Le registre ne démontre ni sa correction scientifique ni un effet. Programmer le heartbeat indépendamment des longues opérations et coordonner les mutations du registre. Une tranche terminée libère son ticket.

Après interruption, `orchestrate.py stop --reason MOTIF` permet de figer la progression. `status` expose le digest exact `snapshot_sha256`. Une reprise exige une nouvelle admission de budget et d’identité, une horloge recevable, un stockage sain et un nouveau ticket. La commande `live.py acquire --arm "$SNAPSHOT_SHA256" --ticket /dev/shm/t2` exige un état arrêté ou expiré, relit la chaîne et refuse une autre version du plan ou une limite absolue dépassée. Une tentative abandonnée reste inscrite. Sa remplaçante reçoit un autre identifiant, sans allonger l’essai d’origine. `live.py boundary` peut réconcilier un accusé de clôture perdu uniquement si l’historique, les deux preuves et la frontière le permettent.

## Format et contrôle de conservation

Le collecteur conserve dans le PVC une file gzip de segments de 4 Mio bruts au plus et un journal à entrées exclusives. Sous `trg/v1/<campaign>/<version>/<bloc>/<id>/<attempt>/`, `segments/00000001.gz` et `journal/00000001.json` existent de façon identique sur chaque compte. La fiche de séquence engage l’identité, les deux tailles, les SHA-256 avant et après compression et le SHA-256 de la fiche précédente. Une répétition identique reste idempotente et une différence de contenu est refusée. Les PUT de preuve imposent `If-None-Match: *`. Même après un conflit de création, la copie temporaire locale n’est libérée qu’après relecture intégrale et comparaison des segments et des fiches des **deux** destinations. Le journal et les preuves de relecture restent locaux sur disque Retain. Aucune purge d’objets distants ou de tentatives.

La clôture compare le flux reconstruit aux octets attendus du producteur, le nombre de séquences et la chaîne, publie `manifest.json` dans chaque réplique, effectue deux relectures intégrales et inscrit `state/<même préfixe>/commit.json`. Après fermeture ou arrêt explicite, `orchestrate.py seal` relit la chaîne depuis la tête, contrôle toutes les transitions, refait les vérifications, compte les tentatives interrompues et publie le bilan sur les deux comptes. Le calcul peut être arrêté indépendamment de ce scellement exécuté par une autre tâche Azure autorisée. Un arrêt incomplet reste identifiable par `phase` et `unresolved`.

`live.py restore-b --version V --block B --trial T --attempt A --manifest SHA` reconstruit les octets à partir du compte B sans lire les autres comptes. Fournir l’empreinte indépendante du manifeste. Le collecteur refuse une sortie existante et tout risque de consommer le dernier quart du volume ou des inodes. Le répertoire est sur le PVC dédié. Il n’est exploitable qu’avec `VERIFIED.json` après contrôle de la relecture.

`preserve.py interrupted` protège le préfixe disponible d’une tentative explicitement arrêtée. Un préfixe incomplet ne reçoit jamais de manifeste de réussite et un fragment non publié exige un examen. Hors bloc, `preserve.py health --cutoff-utc-seconds N` transfère les instantanés de télémétrie antérieurs à une borne UTC exclusive, minute entière déjà révolue depuis 120 s. Utiliser une nouvelle borne pour un bilan ultérieur. Les deux dernières minutes restent sur le volume jusqu’au passage suivant. Les objets auxiliaires vont sous `trg/health/v1/`. Le disque ne doit pas être libéré sans vérification de la dernière borne pertinente.

