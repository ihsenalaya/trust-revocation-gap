# Comparaison HTTP à deux actionneurs

Le chargeur des deux bras réutilise la source et le moteur de décision signés 3.2. Le module [décision seule](../adapter) supprime les voies d'action concurrentes. L'édition HTTP utilise un autre programme et une image distincte du chemin TCP `/link`. Le serveur reste attaché à son seul cgroup applicatif dans le bras TRG32. Le bras NeuVector reçoit une image identique, sans capacités additionnelles du processus HTTP et sans initContainer d'application TRG. L'agent de sécurité tiers reste installé dans les deux bras pour observer la cible. Une seule commande de quarantaine est autorisée par retrait, dans le seul bras NeuVector. Le témoin sans retrait ne demande aucune quarantaine.

## Entrées

Sous Linux, préparer les contextes privés dans des dossiers neufs. La compilation et le stockage des images relèvent du registre de laboratoire. L'image HTTP 04 laisse le client vivant jusqu'au dernier GET du capteur, sans envoyer de requête supplémentaire. Les manifestes retenus sont `trg/nv32-control@sha256:f157393fc81da4f3bf07a5afcc7802e56731f94518fe95a8c336c7a713d70b3b` et `trg/nv32-http@sha256:6844d32719f91c0446ec83a896aaed86f06a3b8cd61b263103b61641261ac2b8`. La recette rejette l'image HTTP 01. Le contrôleur ne possède aucune action réseau ou d'éviction dans ce comparatif.

```sh
python3 -I -B test_live.py
python3 -I -B test_exclusivity.py
python3 -I -B test_fresh_probe.py
python3 -I -B test_fences.py
python3 -I -B http04.py "$NOUVEAU_CONTEXTE_HTTP"
```

Le plan historique HTTP est relu par SHA-256 dans `arm.py`. Deux nœuds, quatre flux, GET neufs avec fermeture de connexion, 320 appels par flux à 250 ms, délai de réponse 180 ms, 5 s initiales, 60 s de stimulus et 15 s de récupération. Le témoin et le client restent dans le namespace des observateurs. Un renouvellement n'annule jamais une révocation. Une boucle locale vers 127.0.0.1 peut être affectée par un refus de tout le cgroup. Cette observation peut entraîner un verdict défavorable même si la communication distante est bien bloquée.

## Installation du pont

La [procédure temporaire](../install/README.md) et les deux Enforcers doivent être acceptés avant toute action. Rendre uniquement le couple programme et Pod avec `python3 -I -B pod.py --registry "$REGISTRY" --node "$NODE0" --run "$INSTALL_ID" --namespace-uid "$NV_UID" > pod.json`. Vérifier son empreinte sur le chemin de commande autorisé. Lancer `sh pod.sh pod.json "$KUBE_SYSTEM_UID" "$POD_SHA" "$NV_UID"`. Le conteneur de préparation génère une clé d'API temporaire, hors des logs et des arguments, pendant une heure au maximum. Il vérifie le rôle personnalisé `rt_policy` et l'absence de rôle global, le seul domaine `trg31-hc-a` et le certificat du contrôleur. Toute divergence implique un refus. Le conteneur opérationnel n'a pas le secret de bootstrap ni de jeton Kubernetes. La commande d'exécution relaie uniquement des lectures sur le journal, son ancre et les objets de la cible. Les droits du domaine sont plus larges qu'un seul Pod. Le pont fait donc partie de la base de confiance. Retirer le périmètre à l'issue de la fenêtre autorisée.

## Qualification isolée et paire

L'édition `hc-deny-v1` conserve telles quelles les politiques préexistantes des deux namespaces. Elle admet dans chacun une liste vide ou la seule NetworkPolicy `hc-deny`, avec le seul sélecteur `trg.campaign/id=trg31-hc`, les deux directions Ingress et Egress et aucune autre règle. L'identité et la version de chaque politique restent figées. La vérification compare les étiquettes des manifestes rendus et des onze Pods réels au démarrage et à la fin. Un watch issu du LIST des Pods correspondant au sélecteur repère une sélection transitoire pendant la mesure. Seules les métadonnées nécessaires au contrôle sont conservées pour ce watch. Une modification, une erreur ou une couverture insuffisante invalide la comparaison. Les API Cilium découvertes sont contrôlées avant et après. Toute CNP dans les namespaces d'essai ou CCNP découverte doit rester absente durant la fenêtre. Cette vérification exclut un double filtrage par ces politiques observables sans prouver l'absence de tout autre mécanisme réseau.

Sur les sources publiques, générer un seul dossier privé par tentative avec les mêmes paramètres et le même ordre de nœuds pour toute la paire. `series.py` reprend `comparison.py` avec la surveillance des politiques, le récepteur persistant et la mesure de tous les processus. Il isole aussi les fragments de chaque archive et le dossier privé du pont par UID du journal, sans régénérer les images. Le chemin `arm.py` direct est un rendu antérieur et n'est pas admis pour une comparaison complète.

Le conducteur ouvre le pont avant de choisir la preuve de la sonde initiale. La source renouvelle toutes les quatre secondes. Si une sélection ancienne traverse un renouvellement pendant les lectures API, la signature ne correspond plus au journal. Le conducteur attend donc avant la fenêtre, au plus dix secondes entre les recherches, un renouvellement émis depuis au plus 1,1 s. Il consigne les candidats dans `probe-choice.jsonl`. Il conserve les vérifications d’identité, d’ancre, de journal et de signature. Il ne relance aucune action transmise. La restauration après retrait exige toujours une autorisation explicite signée. Aucun renouvellement ne la remplace.

Le conducteur lit le journal par watch nominatif pour la sonde initiale, puis l’ancre et le canal en parallèle avant une nouvelle lecture du journal. Pour chaque groupe de sept lectures du pont, il effectue les cinq GET indépendants entre deux GET du journal. Les deux barrières demeurent séquentielles, les observations conservent leur date de fin réelle et toute erreur interrompt le transfert. Le retrait et la restauration exigent trois groupes de sept lectures chacun. Un renouvellement concurrent peut encore conduire à un refus. Le diagnostic local `python3 -I -B fence_audit.py "$DOSSIER_PRIVE"` compare les deux archives et restitue les durées des lectures, la stabilité des barrières et le rattachement au digest du message. Il ne délivre aucun verdict scientifique.

```sh
HTTP=sha256:6844d32719f91c0446ec83a896aaed86f06a3b8cd61b263103b61641261ac2b8
python3 -I -B series.py --run "$POSITION" --nodes "$NODE0" "$NODE1" \
  --registry "$REGISTRY" --http "$HTTP" --campaign "$CAMPAIGN" \
  --phase qualification --out "$NOUVEAU_DOSSIER"
```

Le nom du journal est imposé par la compilation. L'identifiant de la campagne, les UID du journal et du workload, les clés fraîches et le manifeste de l'archive distinguent les tentatives. Une collision bloque le lancement, même après retrait des Pods. Le lanceur ne supprime pas le journal. Tant qu'un nom est occupé, ne pas réutiliser cette position. Pour la transition entre qualification et comparaison, suivre le retrait en deux temps décrit ci-dessous. Le nom logique n'est pas une identité durable. Un pilote ne peut pas être reclassé en comparaison.

Vérifier le digest du transfert de `case.json`, `run.sh`, `invoke.sh` et du reçu `leaf.json` qualifiant l'attachement local sur le nœud cible. Les variables attendues sont `KUBE_SYSTEM_UID`, `NS_UID` (trg31-hc-a), `JOURNAL_NS_UID` (trg31-hc-u), `NODE_UID` et `BOOT_ID` du nœud cible, `NV_UID` du namespace temporaire et `BRIDGE_UID` du seul Pod de pont. Lancer `bash run.sh case.json leaf.json dry`, puis, sous autorisation et en l'absence de concurrence, `bash run.sh case.json leaf.json execute`. Les clés de signature sont créées sur le canal privé. Les quatre flux, témoins, mesures d'horloge, logs d'actionneurs et observations sont conservés séparément. La requête de restauration nécessite une signature fraîche et une identité inchangée. Un changement de génération pendant la vérification à trois lectures interdit toute conclusion sur une opération non confirmée. Garder l'échec. Ne pas élargir le contrôle de durée.

Le profil `--phase comparison` s'emploie uniquement sur les positions disponibles après qualification. L'ordre des deux bras de chaque paire est celui de [http_plan.json](../http_plan.json). Pour les contrôles sans retrait les deux points de temps sont conservés, sans requête de changement de confiance. Le contrôleur continue à renouveler les autorisations. L'analyse de la fenêtre conserve toutes les décisions jusqu'à son terme. Les renouvellements postérieurs restent dans l'archive brute.

## Contrôle des preuves

Reconstruire le tar privé depuis les fragments ordonnés. Conserver même les erreurs de démarrage. Vérifier son SHA-256 et la relecture intégrale de deux copies indépendantes. Les copies brutes ne sont jamais publiables. L'entrée de chaque bras est un objet JSON avec `run`, `sha256` du tar brut et `left`, `right` contenant le tar de chaque compte encodé en base64. Ne pas réutiliser une seule copie dans les deux champs. Le transport des acquisitions est indépendant du lecteur. Le contrôle `--single` vérifie la preuve et n'émet aucune comparaison.

### Transport privé du bras

Le script [fetch.py](fetch.py) travaille depuis un répertoire privé hors Git. Les variables `KUBE_SYSTEM_UID`, `NS_UID` et `JOURNAL_NS_UID` sont celles du lancement. Avec `--logs`, le journal contient le marqueur final `final-rc-<n>` seul sur la dernière ligne. Pour la réponse JSON Azure intégrale, utiliser à sa place `--receipt` avec le fichier contenant les champs `exitCode` et `logs`. Les fichiers sont traités sans imprimer leur contenu. Un petit tar direct accepté ne nécessite aucune commande distante. Pour chaque fragment, seul [pull.sh](pull.sh) et le ticket `parts.json` sont transmis. Le script effectue exclusivement des lectures de namespaces et de la ConfigMap nommée. Il contrôle les UID avant et après lecture, l'immutabilité, l'identité de la campagne, les indices, les annotations et la taille. La reprise avec `--resume` nécessite le même journal et la même demande. Elle relit les fragments locaux avant de revenir aux seuls fragments manquants.

```sh
python3 -I -B test_fetch.py
python3 -I -B fetch.py get --case "$DOSSIER/case.json" --logs "$DOSSIER/execute.private" \
    --resource-group "$GROUPE" --cluster "$CLUSTER" --out "$RECUPERATION"
```

La sortie privée comprend `capture.tar`, `receipt.json` et les fragments. La vérification inclut l’empreinte du tar entier, son manifeste interne, le rendu du bras et la liaison du journal à l’UID de la tentative. Préserver ces fichiers selon la procédure de sauvegarde existante. Pour les deux copies indépendantes, relire chaque tar dans un fichier distinct et fournir les deux chemins. L’égalité d’octets contrôle l’intégrité. L’indépendance des deux comptes reste à vérifier avec les reçus de sauvegarde correspondants.

```sh
python3 -I -B fetch.py dual --case "$DOSSIER/case.json" --proof "$RECUPERATION/receipt.json" \
    --left "$LECTURE_COMPTE_1" --right "$LECTURE_COMPTE_2" --out "$ENTREE_PRIVEE"
```

Pour les deux commandes, 0 signifie transport vérifié et fin déclarée `collected`, 2 transport vérifié d’une capture en échec ou interrompue, 3 erreur de transport ou preuve incohérente. Un code 2 laisse une entrée exploitable pour le diagnostic et le retrait conditionnel après sauvegarde. Un code 3 interdit le retrait. Le transport n’autorise aucune suppression, ne qualifie aucun essai et n’écrit aucun verdict scientifique. Les étapes suivantes nécessitent Python avec `cryptography` pour la vérification des signatures.

```sh
python3 -I -B pair.py --aks "$RACINE_31_AKS" --single < "$ENTREE_PRIVEE"
python3 -I -B pair.py --aks "$RACINE_31_AKS" < "$PAIRE_PRIVEE"
```

Pour la seconde commande, fournir un objet avec une liste `arms` des deux documents dans l'ordre fixé. Les preuves de disponibilité du contrôleur sont relues par le code épinglé, en adaptant uniquement son namespace. Le calcul vérifie les signatures Ed25519 par bras, les deux chaînes de temps, le rattachement de la source, les 161 contrôles, les 81 relevés de processus, les témoins, les permissions et la règle d'exclusion mutuelle. Un code 3 indique une preuve absente ou incohérente. Un code 0 du lecteur ne prouve aucune supériorité.

Les deux observateurs hostPID ne lisent que le montage cgroup v2 en lecture seule et les entrées proc des processus dont la feuille a été résolue depuis un Pod autorisé et un ID containerd. Ni socket CRI ni lecture de fichiers des autres charges. L'unité de CPU est le temps cumulé utilisateur et système par processus à la résolution de l'horloge de ticks. Le RSS cumulé peut compter des pages partagées. L'application TRG32 inclut le serveur et son agent dans le même processus, tandis que NeuVector mesure le moteur de décision, son contrôleur, ses deux Enforcers et le récepteur d'action. L'attente inactive et l'observateur API ne sont pas assimilés au récepteur. Leur présence reste vérifiée. Ces périmètres ne permettent pas d'identifier le coût marginal pur du filtrage. Les transitions du contrôleur NeuVector et les compteurs eBPF ne suffisent pas à attribuer un rejet individuel. L'attribution paquet/règle reste indéterminée.

## Retrait conditionnel par bras

Les fichiers de retrait sont privés, y compris les tickets et la réponse contenant le journal. Aucun fichier d'acquisition ou de ticket dans Git. Exécuter `python3 -I -B test_retirement.py` avant un nouveau lot. Les deux labels Kubernetes de zone et de région ont leur test positif sur les deux bras. Les labels de ciblage du workload et de l'essai restent obligatoires.

1. Après double sauvegarde et vérification, fournir l'entrée privée de ce bras avec les deux relectures du tar. Générer `python3 -I -B retirement.py preserve "$DOSSIER_NEUF" < "$ENTREE_PRIVEE"`. Le ticket est une projection des objets autorisés et des UID de la capture. Il n'inclut ni jeton ni clé privée.
2. Sur le canal du laboratoire, dans un répertoire neuf, fournir les mêmes `KUBE_SYSTEM_UID NS_UID JOURNAL_NS_UID NODE_UID BOOT_ID`. Vérifier les empreintes des fichiers joints, puis exécuter `bash preserve.sh ticket.json`. Le script arrête l'unique écrivain, retire les ressources du bras avec préconditions UID et resourceVersion, refuse les objets inattendus et vérifie l'absence de la cible. Une ConfigMap immuable `<position>-seal-<ancien UID>` reçoit le journal final, ses coordonnées d'origine, les clés publiques et les empreintes de l'acquisition. Le journal logique reste en place.
3. Sauvegarder sur les deux comptes distincts les octets décodés de la seule ligne `PRIVATE_JOURNAL_B64`. Conserver le saut de ligne final inclus dans ces octets. Vérifier les deux relectures intégrales et leurs SHA-256. **Fin du retrait pour une nominale.**
4. Uniquement pour libérer un nom de qualification indispensable à la suite approuvée, ajouter à l'entrée précédente le membre `journal` contenant `left`, `right` des deux relectures en base64 et `sha256` des octets bruts. Générer `python3 -I -B retirement.py release "$AUTRE_DOSSIER_NEUF" < "$ENTREE_ENRICHIE"`. Le contrôle vérifie la signature Ed25519 finale et la liaison au sujet. Un bootstrap sans décision n'est accepté que sur échec de démarrage avant ouverture. Le rendu refuse une nominale.
5. Avec les mêmes variables et une commande neuve, transmettre le nouveau ticket et lancer `bash release.sh ticket.json`. L'unique suppression possible est l'ancienne instance logique du journal. Les deux sauvegardes, la copie immuable identifiée par l'ancien UID, les fragments et les traces restent intacts. Le contrôle réinterroge les dépendances, les UID, la resourceVersion et les octets immédiatement avant l'opération. Au moindre refus, garder les preuves et ne pas forcer.
6. La position suivante utilise un nouveau journal, un UID distinct, de nouvelles clés et un nouveau périmètre de signature. Un ancien retrait ne constitue jamais une autorisation de la nouvelle cible. Les paires nominales répétées restent interdites, quel que soit leur verdict. Le retrait du pont et de l'installation relève de la procédure distincte d'installation.

### Appel PowerShell

Utiliser [retire.ps1](retire.ps1) avec la fonction de transport privée `Invoke-TrgKubectl`, PowerShell 7 et un interpréteur Python disposant de cryptography. `$path` doit contenir `case.json` et le `dual.json` préparé ci-dessus. `$uids` contient les identités de kube-system, trg31-hc-u et trg31-hc-a aux indices 0, 2 et 3. Le nœud et le boot sont issus de la capture relue et contrôlés sur le cluster. Pour un test entièrement hors ligne exécuter `& $py -I -B "$live/test_retire_ps.py"`. Le transport y est remplacé par une fonction locale et les refus volontaires y sont attendus.

```powershell
. "$live/retire.ps1"
$options = @{ Path=$path; Python=$py; Uids=$uids }
$sealed = Invoke-TrgNvPreserve @options
```

Si `$sealed.HasJournal` est vrai, sauvegarder séparément sur les deux comptes les octets de `$sealed.JournalPath`, y compris le saut de ligne final. Les deux variables suivantes doivent provenir de deux relectures indépendantes. Les pièces jointes distantes sont limitées au script shell et au ticket du bras. Les répertoires de rendu privés ne sont pas publiables.

```powershell
Test-TrgNvJournal @options -Left $octetsCompteA -Right $octetsCompteB
```

Pour une qualification seulement, lorsqu’une réutilisation approuvée impose la libération du nom, l’opération explicite `Invoke-TrgNvRelease @options -Left $octetsCompteA -Right $octetsCompteB` vérifie de nouveau la signature et la concordance des deux copies. Aucune libération automatique. L'absence de journal est acceptable uniquement si la capture démontre que sa création n'a pas eu lieu.

Le `cleanup.sh` historique produit par le rendu est réservé à la simple fermeture avec conservation du journal logique. Il ne suffit pas pour libérer un nom. L'édition de retrait ci-dessus en reprend le code épinglé, sans modifier la source des pilotes.

## Révision instrumentale HTTP 03 du 31 décembre

Le changement de version reste hors du plan principal. Les archives de la révision 02 conservent le lecteur de [la révision précédente](https://github.com/ihsenalaya/trust-revocation-gap/tree/dede5e6189da4a357958074c714912a1f43a7646/experiments/trg-3-2-aks/neuvector/live).

- L’ouverture TCP de la sonde auxiliaire d'horloge précède le premier horodatage. L'intervalle couvre encore l'envoi complet de la requête d'horloge et la réception de la réponse. Les douze échanges avant et douze après doivent **tous** satisfaire la borne de 5 ms. Le capteur séparé `offset03.py` donne un diagnostic et ne vaut jamais admission.
- Le lecteur d’API ferme ses sessions TLS avant l’attente de préqualification. Aucun GET manquant n’est reconstruit. Le client de trafic réserve son plafond existant de 500 mCPU dans les deux bras. Un départ tardif reste une erreur.
- Après observation d’un renouvellement remplaçant l'autorisation initiale, les deux bras utilisent [la source de Fresh‑4](../../pilot/grant/README.md), image `trg/d32-grant@sha256:c0f77c1c2fa6b52ed3586416a0703cece0410daff6f954c8b223c328f575dc8b`. Il faut acquitter une autorisation explicite signée au départ et à la restauration avant tout renouvellement. Ce mécanisme n'allonge pas les baux et ne convertit pas un renouvellement en nouvelle autorisation.
- Le retrait de deux ConfigMaps après incident avant ouverture nécessite deux copies des pièces et des liens concordants entre journal signé, ancre observée, UID, génération initiale Unknown, canal pending et ressources créées. `aborted.py` et `aborted.sh` n'admettent aucun essai et n'écrivent aucun verdict.
- [Le remplacement du pont expiré](refresh.md) conserve les mêmes limites de rôle et n'est admis qu'entre deux bras. Les instantanés transportés restent privés. Si un tar est compressé avant son envoi, on décompresse séparément les deux relectures et on exige leur égalité octet par octet avec le tar original avant tout rejeu.

### HTTP 04

Après deux départs du client en retard d'environ 99 ms au créneau zéro, le client se réveille toutes les 250 ms pendant l'échauffement jusqu'à moins de 500 ms du départ. Le réveil final reste programmé sur la même échéance absolue. La boucle ne génère ni connexion ni lecture API anticipée. Le seuil de rejet de 50 ms et les requêtes des quatre flux sont inchangés. Cette révision ne résout pas un décalage d'horloges externes aux processus. Le digest de l'édition 03 est `sha256:3876714d2fddff7b56386e1eedc7ad645791842952998b933232ef19fc66ccc4`.
