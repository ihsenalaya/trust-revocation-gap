# Contrôle TRG 3.2 par feuille de cgroup

Ce contrôle mesure une intégration **partielle** sur un nœud à la fois. Il est distinct du pilote protégé par le webhook. Aucun résultat de cette voie ne qualifie l'admission ni la persistance des liens au redémarrage. Deux exécutions sur deux nœuds ne sont pas un test de trafic inter-nœuds.

## Composants et limites

- Le signataire de laboratoire émet des assertions sur un digest unique. L'opérateur 3.2 existant, backend C, réconcilie l'ArtifactTrustAssessment, la NetworkPolicy réelle, le journal externe signé et les deux ConfigMaps locales. Le paramètre TRG31_CILIUM=0 omet la règle CNP additionnelle. Le CNI existant reste inchangé.
- Les deux clés Ed25519 sont éphémères, dans deux Secrets distincts. Seul l'opérateur dispose d'un jeton Kubernetes. L'accès au journal est limité à get/update sur l'objet du run. Les listes de Pods et ReplicaSets et les créations de ConfigMaps et NetworkPolicies ont nécessairement une portée de namespace. Les autres modifications sont bornées par nom. Il faut des namespaces de laboratoire exclusifs.
- Un conteneur auxiliaire natif du Pod reçoit une copie publique du record par exec après deux lectures à UID/RV identiques encadrant la lecture de l'ancre et du canal appliqué. Son nom trg31-gate répond au contrat de forme du contrôleur. Il sert ici uniquement de relais sur volume mémoire, sans jeton, sans privilège ni socket réseau. Cette transmission expérimentale par kubectl contribue au délai observé. Elle exige un superviseur de confiance et n'évalue pas la rapidité d'un watch.
- L'application est PID 1 de son propre cgroup v2. Elle vérifie les signatures avec fence32 et les générations croissantes, l'identité de la cible, la fraîcheur, le boot et le cgroup. Les UID applicatifs proviennent de Kubernetes, le CID est relevé et lié par le superviseur. Ce montage ne fournit pas de seconde lecture CRI indépendante. Le programme charge uniquement le filtre qualifié en feuille et l'attache dans les deux sens avant d'ouvrir l'écoute. BPF et NET_ADMIN sont limités à ce conteneur. Aucun hostPath, programme Cilium modifié, pin persistant, ClusterRole ni création de namespace.
- L'application et le programme de chargement partagent une frontière de confiance. La réception par le relais et le succès de l'écriture du noyau ne remplacent pas les sondes externes. Le filtre et la NetworkPolicy sont simultanés. Des pertes seules ne permettent pas d'attribuer le délai à l'un des deux. Les compteurs de refus distinguent les sens. Même avec des compteurs positifs, ne pas déduire une attribution individuelle sans preuve complémentaire.
- La vérification hors ligne contrôle la signature de chaque décision et recalcule l'empreinte de l'assertion de source à partir des champs signés par le contrôleur. Le signataire ne journalise pas sa signature complète. La vérification de la signature source reste donc celle du collecteur existant.

## Paramètres et reproduction

Le client et le témoin sont deux Pods distincts sans jeton. L'application et le client émettent vers le témoin. Le client émet aussi vers l'application. Chaque couple a un flux neuf et un flux persistant. La connexion persistante reste identique même après un timeout. Chaque flux prévoit 80 départs à 200 ms d'intervalle et un délai de réponse de 130 ms. La synchronisation préalable est hors dénominateur. Le superviseur demande le retrait 2,5 s après observation du démarrage, puis une autorisation explicite 4 s après constat de l'activation du refus et capture de la NetworkPolicy. Les temps réellement mesurés prévalent. Les trois décisions imposent TRUSTED, REVOKED, TRUSTED. Les deux autorisations exigent au moins 6 s de fraîcheur restante à la réception. La date d'expiration monotone est calculée sur la durée restante diminuée de 5 ms, sans prolongation automatique.

Depuis ce dossier, préparer le contexte privé neuf et le vérifier. Les tests Go du Dockerfile utilisent le vrai fichier objet épinglé, sans charger de programme. Les tests Python sont synthétiques et hors campagne.

```bash
python3 -I -B context.py "$CONTEXT"
az acr build --registry "$REGISTRY" --image "trg/d32-link:$TAG" \
    --build-arg "REGISTRY=$REGISTRY.azurecr.io" "$CONTEXT"
python3 -I -B test_replay.py -v
python3 -I -B test_run.py
shellcheck run.sh cleanup.sh
```

Le rendu lie le digest de contrôle existant. Vérifier le manifeste amd64 de l'image produite par rapport au digest PIN du lecteur avant le lancement. Utiliser uniquement le contexte privé déjà autorisé et un reçu de qualification kernel/check.sh sur le même nœud et le même boot. L'identifiant trg32-link-u-NN place la cible dans trg31-hc-u et le journal dans trg31-hc-a. Le suffixe a inverse ces deux namespaces. Le script refuse un conflit avec les noms fixes du contrôleur.

```bash
export KUBE_SYSTEM_UID NS_UID JOURNAL_NS_UID NODE_UID BOOT_ID
python3 -I -B render.py --run "$RUN" --node "$NODE" --registry "$REGISTRY.azurecr.io" \
    --digest "$IMAGE_DIGEST" --out pilot.json
bash run.sh pilot.json leaf.json dry
bash run.sh pilot.json leaf.json execute
```

Le superviseur conserve le code de sortie, les erreurs et la sortie privée. Un tar court est transmis en Base64. Si la chaîne dépasse 380 000 caractères, récupérer les champs data.part des ConfigMaps immuables par index après contrôle de leurs UID. Décoder la concaténation exacte et vérifier le SHA-256 du tar. Toute absence ou contradiction bloque la validation. L'archive conserve les mesures et identités privées. Les fichiers de clés restent hors archive.

Vérifier les deux copies et les extraire séparément, sans liens symboliques ni chemins absolus ou hors dossier. Utiliser comme pin le SHA-256 du fichier SHA256SUMS retrouvé sur les deux copies. Le refus de vérification ne doit jamais être converti en succès. Le retrait des objets propres au run intervient uniquement sur instruction de l'exploitant après relecture des deux copies. Il préserve le journal signé et les fragments d'export.

```bash
python3 -I -B replay.py "$RUN" --manifest-sha "$COPY_A_SHA256"
export COPY_A_SHA256 COPY_B_SHA256
bash cleanup.sh "$RUN"
```

Le lecteur borne T0 par l'intervalle du commit signé, publie la livraison au processus, l'application locale, les succès postérieurs et les groupes de cinq refus. Il distingue les réponses arrivées tardivement des réceptions différées et des traitements éventuellement acceptés. Un refus stable descriptif n'exclut pas un retour ultérieur du trafic. Les bornes temporelles sont des incertitudes de mesure, sans inférence statistique à partir des requêtes individuelles.
