# Deux lecteurs après retrait signé

Le test exerce la fonction de décision de l'admission 3.2 dans deux nouveaux processus. Il réutilise le dernier retrait P14/B conservé. Chaque processus vérifie la portée, les signatures et le lien entre deux générations adjacentes avec le même code Go que l'admission. La ConfigMap ne change jamais. Les Pods se succèdent sur les deux nœuds du plan initial. L'ordre des arguments fixe le premier lecteur. Une identité indépendante du nœud d'origine est nécessaire pour interpréter « même nœud » au sens du contrôleur initial.

Le contrôle positif historique réévalue l'ancien TRUSTED à l'instant enregistré de décision. En direct, Open authentifie les deux enregistrements à l'heure réelle du lecteur. VerifyDecision accepte le retrait courant correspondant, puis doit refuser le même retrait avec l'ancienne ancre. Seule l'ancre change entre ces deux appels. Verify doit refuser l'autorisation dans les deux cas. Le reçu distingue l'expiration de l'ancien bail et l'incompatibilité de l'ancre. Les tests Go couvrent aussi le cas où l'ancien bail serait encore valide.

**Portée.** Deux lectures de la barrière signée ne mesurent ni un refus d'admission par l'API ni une éviction, une résistance à la compromission du signataire, un redémarrage du contrôleur entier ou un effet réseau. Cette vérification reste hors dénominateur.

## Préparation privée

Exécuter depuis ce dossier. Le contexte de construction ACR privé doit seulement contenir Dockerfile, main.go, main_test.go et ../fence32/fence.go copié à sa racine sous le nom fence.go. Le Dockerfile vérifie l'empreinte de fence32, exécute go vet et go test et construit sans dépendance distante. Conserver l'empreinte du manifeste linux/amd64 publié sous trg/reader. Prévoir un répertoire privé neuf hors dépôt pour les fichiers de travail.

Les contrôles locaux utilisent Python avec cryptography et des clés éphémères. Aucune valeur produite par ces tests ne doit être comptée parmi les mesures.

~~~sh
python3 -I -B test_reader.py -v
bash -n check.sh
bash -n cleanup.sh
shellcheck check.sh cleanup.sh
~~~

Vérifier au préalable les deux copies P14 par p14/audit32.py et l'identité de la ConfigMap conservée. L'entrée RAW est le flux exact de raw.json.gz décompressé, sans nouvelle sérialisation. Les valeurs d'inventaire proviennent de la cible autorisée. RUN est un identifiant neuf de forme trg32-read-NN. Le rendu ne contient que les données publiques de signature, les identifiants utiles et les deux enregistrements nécessaires. Il reste privé.

~~~sh
umask 077
python3 -I -B render.py --run "$RUN" --image-sha "$IMAGE_HEX" \
  --journal-ns-uid "$HC_A_UID" --nodes "$NODE0" "$NODE1" \
  --node-uids "$UID0" "$UID1" --boots "$BOOT0" "$BOOT1" \
  < "$RAW" > "$PRIVATE/bundle.json"
~~~

## Exécution dans le laboratoire

Le client de gestion lit les UID de namespaces, de nœuds et de la ConfigMap. Il vérifie les pressions, les deux boot ID, la version de ressource et les données de retrait avant et après lecture. Il consulte le volume du collecteur pour éviter une mesure concurrente. Le client ne crée que les deux Pods. Aucun Role, compte ou webhook supplémentaire. L'image scratch s'exécute comme utilisateur 10001, sans jeton monté, sans capacité ajoutée, sans client réseau et avec un seul volume de données projeté en lecture seule. La durée maximale de chaque Pod est de 60 s.

~~~sh
az aks command invoke --resource-group "$LAB_RG" --name "$LAB_AKS" \
  --file check.sh --file "$PRIVATE/bundle.json" \
  --command 'bash check.sh bundle.json dry' --output json > "$PRIVATE/dry.json"
jq -e '.exitCode==0 and (.logs | contains("dry-only"))' "$PRIVATE/dry.json" >/dev/null
az aks command invoke --resource-group "$LAB_RG" --name "$LAB_AKS" \
  --file check.sh --file "$PRIVATE/bundle.json" \
  --command 'bash check.sh bundle.json execute' --output json > "$PRIVATE/call.json"
jq -er '.logs' "$PRIVATE/call.json" > "$PRIVATE/receipt.json"
jq -e '.exitCode==0' "$PRIVATE/call.json" >/dev/null
python3 -I -B replay.py "$PRIVATE/bundle.json" "$PRIVATE/receipt.json" \
  --source-stdin < "$RAW"
~~~

Le seul argument transmis au cluster au titre de l'essai est le fichier bundle.json avec le script. Ne transmettre ni RAW ni clé privée. Préserver la réponse brute de gestion même en cas d'erreur. Un journal tronqué, une erreur de téléchargement ou tout doute sur les UID interdit un résultat favorable. Le rejeu Python recalcule les signatures, les affectations, les empreintes des données lues et les conditions du verdict. Il exige l'identité des deux instantanés par lecteur. Les heures de chaque lecture sont confrontées uniquement aux heures du même Pod. La séquence des deux créations repose sur le lanceur. Le code de sortie du lanceur n'est pas le verdict. Le rejeu renvoie 0 pour PASS, 1 pour FAIL ou 2 pour INCONCLUSIVE. Sans --source-stdin il ne vérifie pas la filiation complète P14.

## Retrait borné

Archiver séparément bundle.json et receipt.json sur les deux comptes privés. Relire les quatre objets et vérifier les empreintes, puis fournir les deux SHA-256 du **fichier receipt.json exact**, fins de lignes comprises. Le script ne vérifie pas lui-même les accès Blob. En cas de divergence, de ligne d'exécution absente ou de Pod encore actif, préserver les données et diagnostiquer avant de retirer quoi que ce soit.

~~~sh
az aks command invoke --resource-group "$LAB_RG" --name "$LAB_AKS" \
  --file cleanup.sh --file "$PRIVATE/bundle.json" --file "$PRIVATE/receipt.json" \
  --command "COPY_A_SHA256=$SHA_A COPY_B_SHA256=$SHA_B bash cleanup.sh bundle.json receipt.json" \
  --output json > "$PRIVATE/cleanup.json"
jq -e '.exitCode==0' "$PRIVATE/cleanup.json" >/dev/null
~~~

Le retrait conditionné par UID et resourceVersion porte uniquement sur les lecteurs terminés rattachés au reçu. La ConfigMap reste en place. Conserver les preuves privées de sauvegarde et de retrait. Toute nouvelle lecture nécessite un autre identifiant.
