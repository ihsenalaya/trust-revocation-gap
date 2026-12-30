# Qualification Azure Disk CSI par API privée

Ce répertoire fournit une bibliothèque à intégrer dans un superviseur déjà admis. Il ne contient aucun lanceur de campagne. La construction ACR exécute seulement des tests logiciels avec serveur simulé et création de socket interdite. Aucun de ces tests ne démontre la disponibilité du cluster ou du disque.

## Recette de vérification logicielle

Le contexte ACR est la racine des sources. Le fichier est `qualification/private/Dockerfile`. Il prend les sources Python de `storage`, `networkpath/probe.py`, les modules `aks`, `inventory`, `permissions`, `recipe` de `qualification`, les modules `pod`, `qualify`, `receipt` de `bufferimage` et les sources de ce répertoire. Il fonctionne sans argument de construction, identité de test ou jeton. L'instruction RUN est la suivante.

```sh
python3 -I -B -S /opt/trg/qualification/private/test_private.py -v
```

Le test positif traverse la préparation, les six créations, le PATCH, les journaux du Pod, les calculs historiques et la relecture. Les tests de refus couvrent notamment les droits excessifs, la dérive du périmètre, un remplacement de source, une capacité erronée, un accusé perdu, un faux journal et le doublon de PATCH. Ces données ne font partie d'aucune matrice expérimentale.

## Frontière de confiance

Seul le superviseur privé détient le bail et contrôle l'autorisation externe. Il vérifie et scelle **avant** l'appel le groupe, l'ID ARM et le resourceUID de l'unique cluster de laboratoire, sa configuration actuelle, son identité Entra, son réseau privé Azure CNI Overlay et Cilium, l'inventaire des droits hérités, les droits CSI, l'image par digest, le contenu de la sonde, la double écriture, le coût autorisé et la protection d'arrêt indépendante. Il est responsable de l'exclusivité du namespace et des volumes, y compris face aux autres acteurs. Aucun hachage fourni par le seul processus de qualification ne remplace ces contrôles.

L'adaptateur ne fait aucune requête ARM et ne construit aucune commande de cluster. Les imports de `qualification` réemploient des constantes, des contrôles de provenance, la sérialisation canonique et le filtrage des résultats. Aucune instance de l'ancienne classe Session n'est créée. Le seul transport de production reprend `networkpath/probe.py` pour la résolution privée, l'IP unique approuvée, le certificat épinglé, le nom TLS et l'identité managée sélectionnée sur IMDS. Le jeton de courte durée reste en mémoire. Un appelant ne peut fournir ni URL de substitution, ni en-têtes HTTP, ni token statique, ni manifeste. Les identifiants, certificat et paramètres d'identité du superviseur restent dans l'environnement privé. Aucune valeur brute de ces éléments ne figure dans les reçus.

Le chemin réseau est préalablement validé par le GET indépendant de `kube-system`. Son reçu ne confère aucun droit supplémentaire. Chaque nouvelle session vérifie l'UID du namespace système et les deux nœuds attendus. L'inventaire exige les quatre namespaces natifs, des charges système reconnues par `inventory.native`, aucun PV ou PVC préexistant, les classes attendues, le pilote Disk CSI et des listes complètes bornées à 250 entrées. L'état des nœuds et l'absence de pression sont contrôlés plusieurs fois. Tout objet imprévu, pagination, désaccord d'empreinte, refus HTTP ou expiration suspend la qualification.

## Contrat du superviseur

L'interpréteur Linux isolé importe par chemin approuvé `private_qualify` et `replay` depuis ce répertoire. L'appel nominal est le suivant.

```python
report = private_qualify.from_supervisor(
    raw, external_sha256, ca_b64, check_lease,
    append=append, copies=copies, prefix=prefix,
)
wire = private_qualify.serial(report)
```

`raw` est le JSON canonique octet pour octet de la décision approuvée. Utiliser `qualification/aks.serial`, qui trie les clés, encode en ASCII, sans espace, NaN, BOM ni fin de ligne. L'empreinte SHA-256 externe couvre ces octets. L'origine authentifiée et indépendante de cette empreinte relève du superviseur. `ca_b64` contient uniquement le certificat public de l'autorité TLS déjà épinglée. Les exceptions avant entrée dans `perform` doivent être conservées comme refus sans journaliser leur contenu brut. Toute exception ou réponse incomplète interdit l'étape suivante.

| Champ de la décision | Règle |
|---|---|
| `schema`, `mode`, `campaign`, `session` | `trg.aks.private-csi/1`, mode ci-dessous, campagne du groupe dédié, aléa privé de 32 caractères hexadécimaux non nul et stable |
| `subscription_id`, `client_id`, `cluster_id` | Abonnement approuvé, identité managée dédiée du superviseur, chemin ARM exact du cluster |
| `disableRunCommand`, `private_cluster`, `local_accounts_disabled`, `disk_csi_enabled`, `version` | Quatre vrais booléens, version exacte 1.35.10 |
| `disk_scope` | `managed` par défaut contractuel, à renseigner explicitement. `lab` exige aussi `csi_lab_authorization_sha256` |
| `cluster_uid_sha256`, `system_uid_sha256`, `review_sha256`, `path_receipt`, `private_path_sha256` | UID ARM approuvé et UID Kubernetes observé, revue externe, objet complet du GET de préqualification et empreinte canonique. Âge maximal de ce GET de 60 min |
| `fqdn`, `api_ip`, `ca_sha256` | Triplet nom privé de la zone AKS de la région, IP privée unique, empreinte du PEM décodé |
| `approval_sha256`, `rights_sha256`, `watchdog_sha256`, `worker_sha256` | Épingles indépendantes de l'admission, de la revue des droits, de la garde active et du fichier exact `disk_worker.py` déployé |
| `issued_at`, `deadline` | UTC à la seconde avec suffixe Z. Admission initiale de 15 minutes au plus. Échéance au plus tard le 5 janvier 2027 à 22 h UTC, sous réserve d'une limite externe plus courte |
| `config` | Paramètres `bufferimage/pod.values` sous forme de chaînes. TRG_GIB=128, TRG_APPROVED_MAX_GIB=256, TRG_LARGEST_BYTES, TRG_PEAK_BPS, TRG_COMMIT, TRG_ACR, TRG_IMAGE. Le dépôt et le digest de l'image tampon sont épinglés |

`check_lease(session, mode)` doit répondre strictement True uniquement si le bail externe est encore unique et valide, la garde d'arrêt armée, les preuves et limites inchangées. Ce contrôle est rappelé avant et après les échanges. Le superviseur borne aussi en temps les callbacks et l'exécution globale. L'adaptateur impose au plus 1 500 requêtes et 1 500 secondes, une marge minimum de 1 040 secondes au démarrage de la recette, 925 avant le Pod, 600 avant le PATCH, puis 25 par échange.

1. En mode `inventory`, omettre les trois arguments optionnels. L'API lit les inventaires et utilise uniquement des SelfSubjectAccessReview en POST. Le superviseur scelle deux copies identiques de la réponse complète et vérifie leur relecture. Un refus est terminal pour cette tentative.
2. En mode `qualify`, renseigner `inventory_receipt_sha256` et transmettre les deux lectures indépendantes dans `copies`. Leur âge doit être inférieur à une heure. Il faut une réservation exclusive attestant l'absence d'une tentative précédente, `fresh_session=true` et `initial_head=sha(["new", kube.scope(decision)])`. L'identité logique et l'inventaire doivent correspondre à la phase précédente. Le superviseur refuse un préfixe existant même si l'appelant prétend démarrer une session neuve.
3. `append(payload)` consigne chaque ligne canonique dans les deux stockages par écriture conditionnelle sous bail, contrôle la séquence, la tête précédente, l'absence de doublon et l'intégrité de la relecture indépendante, puis retourne la liste des deux SHA-256 relus. Un simple echo du hash ne constitue aucune preuve. Il y a au maximum 14 lignes alternant intention durable avant chaque mutation et accusé après contrôle. Une interruption entre les deux laisse une intention en attente.
4. En mode `recover`, après réconciliation externe des deux têtes, fournir `journal_sha256=sha(prefix)` et `prefix`, la liste ordonnée des objets de journal. Uniquement des GET. Une observation compatible ou un objet absent après perte de réponse ne provoque jamais de réémission. Le résultat reste défavorable à toute admission automatique, même si les 14 lignes existent. Une divergence des copies, un refus ou un doute d'identité imposent le maintien de la clôture et une revue externe.

## Permissions et confinement

Le superviseur doit pouvoir lire les ressources listées dans `kube.LISTS`, le namespace système, les objets nommés de `kube.OBJECTS`, le PV lié et le sous-chemin de journal du Pod. Les vérifications positives et négatives exactes sont produites par `kube.checks()`. Les SSAR ciblées ne démontrent pas à elles seules l'absence de droits hérités. Un modèle Azure RBAC qui accorde simultanément création et modification des Pods peut ne pas satisfaire ces refus. Dans ce cas la qualification reste bloquée.

L'ordre impose un namespace à sécurité restreinte, une NetworkPolicy sans règle permissive dans les deux sens, un SA distinct `trg-buffer-isolated`, la StorageClass, le PVC puis le Pod. Chaque création est précédée d'une validation serveur dryRun et d'une intention scellée. Aucun rôle, binding, secret, accès exec, suppression ou remplacement de ressource n'est prévu. Le Pod s'exécute sans privilège, jeton, identité fédérée ou client d'API actif, sous UID 10001 avec racine en lecture seule. La politique réseau est vérifiée structurellement. La preuve effective de son application relève de la qualification réseau séparée.

Le mode `managed` omet le paramètre de groupe et laisse le pilote CSI gérer le disque dans le groupe natif des nœuds. Aucun acteur de cet adaptateur n'intervient directement sur ce groupe. Le mode `lab` autorise uniquement le groupe de laboratoire après validation distincte des droits du pilote. Le volumeHandle est comparé en mémoire à l'abonnement et au groupe attendus. Le chiffrement ARM n'est pas observé par cette recette. La politique Retain préserve le disque. Les coûts résiduels et l'arrêt externe restent à traiter séparément par l'autorité compétente.

## Mesure et relecture

La sonde vérifie le montage neuf, écrit, synchronise et relit 64 Kio avant et après l'extension. Elle conserve les fichiers probatoires. Elle reprend la projection et le défi de pression de l'image tampon. Le superviseur applique les règles de `storage/safety.py` et l'unique PATCH 128 vers 256 Gio conditionné à l'UID, à la resourceVersion et à la capacité initiale. Il contrôle la capacité du PVC et du PV, le système de fichiers, les identités et l'absence de redémarrage. Le délai mesure l'intervalle monotone entre les deux observations du système de fichiers. Les temps HTTP sont consignés séparément. La projection et le taux de 85 % sont simulés. Le redémarrage porte uniquement sur le processus lecteur.

Le schéma `trg.aks.private-qualification/1` conserve le reçu `csi_raw` rejouable via `bufferimage/receipt.verify`. Il atteste zéro création de binding. Il ne remplit aucun champ de suppression propre à l'ancienne voie. L'admission scientifique demeure indépendante.

```python
summary = replay.verify(approved, inventory_copies, final_copies, final_pin, journal)
```

`approved` est la décision `qualify` décodée et authentifiée. Les paires sont des lectures distinctes en octets, `final_pin` provient du superviseur et `journal` contient les 14 objets scellés. La vérification recoupe les empreintes des mutations, les bornes temporelles des échanges, les réponses et le journal numéroté, les deux traces non vides du Pod de part et d'autre du PATCH, la projection, le calcul du délai et le reçu natif. Elle ne reconstitue pas les réponses d'inventaire privées depuis leurs seuls condensats. La provenance du superviseur, ses autorisations effectives, l'intégrité du stockage et le fonctionnement du garde externe restent des conditions distinctes.
