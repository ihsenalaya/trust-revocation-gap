# Détection des trames périmées sur une session TCP persistante

Ce contrôle complémentaire reprend [le contrôle par feuille de cgroup](../scoped/README.md). Il mesure ce que le destinataire traite réellement après réautorisation. La réussite d'une réconciliation, la réception de données et leur acceptation sont trois observations séparées.

## Contre-exemple observé

Relecture du premier contrôle du nœud 0. Le lecteur de référence a vérifié les empreintes des fichiers, le journal signé, l’identité et les horloges. Les événements réels ont ensuite été rapprochés par flux, séquence, horodatage d’écriture et port. Les délais ci-dessous portent sur les horloges monotones du même nœud.

| Flux persistant | Trames émises sous refus local et reçues après la levée | Acceptées parmi ces trames | Réponses réussies pour les demandes commencées après la levée |
| --- | ---: | ---: | ---: |
| Client vers cible | 31/31 | 0/31 | 1/32 |
| Cible vers témoin | 31/31 | 31/31 | 32/32 |

Pour le sens entrant, les 31 anciennes trames sont reçues entre 6,297 et 6,299 s après la levée. L’application initiale les écarte en comparant leur date de départ à la dernière activation de confiance. Les 32 demandes commencées après la levée sont reçues et acceptées, mais 31 arrivent après leur propre échéance. Une seule obtient sa réponse à temps.

Pour le sens sortant, les 31 anciennes trames sont reçues entre 61,88 et 62,72 ms après la levée. Leur âge va de 201,427233 à 6 200,000987 ms. Le témoin historique accepte toute trame bien formée sur ce flux. Sur les 80 créneaux sortants persistants, 34 acceptations suivent une réception hors délai. Les trois autres ne sont pas confondues avec les 31 écritures pendant le refus local. Le retard est compatible avec la mise en file et les retransmissions TCP. Les journaux applicatifs ne mesurent pas indépendamment chaque retransmission.

## Changement ciblé

L’édition `fresh-1` conserve le moteur, le journal signé, le contrôleur, l’ELF, la NetworkPolicy, les six flux, les 80 créneaux espacés de 200 ms, le délai de 130 ms et le même démarrage. Aucun changement de nœud, aucune répétition d’un créneau et aucune reconnexion pour les flux persistants. Le dossier s'appelle `reconnect` pour identifier l’étude de la reprise du trafic. La même socket est vérifiée sur chaque flux persistant.

Deux champs numériques complètent la trame du protocole de laboratoire. L’échéance vaut la date planifiée plus 130 ms. La cible annote ses écritures sortantes de la génération du bail actif, ou de zéro si le retrait est appliqué ou le bail expiré. Les écritures restent tentées aux mêmes instants. Le témoin exige une génération active communiquée par la cible coopérative et refuse une génération antérieure à celle déjà acceptée. À la cible, la date d’envoi entrante doit être postérieure ou égale à l’activation courante. Sur chaque flux les deux destinataires rejettent les doublons, les séquences anciennes et les décisions d’acceptation à partir de l’échéance. Un verrou local coordonne l’échantillon applicatif, le changement de génération et l’activation de la règle. Le contrôle ne réécrit pas les traces historiques.

Cet accord suppose deux processus coopératifs dans le même domaine temporel, avec une seule origine pour chaque flux. Les champs supplémentaires ne portent pas de signature par message. L'opérateur et le journal vérifient les preuves Ed25519 par génération. Un émetteur malveillant pourrait mentir sur ses métadonnées. Une émission déjà autorisée avant le retrait peut encore atteindre le destinataire dans son délai. Le contrôle ne purge pas les tampons TCP et ne garantit ni la reprise immédiate ni l'absence de livraison d’octets. La causalité exclusive eBPF reste indéterminée en présence du CNI. La taille des trames et le coût de la vérification changent. Le délai applicatif, la circulation réseau et l’effet d’une modification du noyau ne doivent pas être confondus.

## Construction et vérification

Utiliser des dossiers privés neufs. La projection contrôle les sources historiques par empreinte. Le build du registre utilise le véritable ELF épinglé par empreinte SHA-256 et conserve les tests du parent. L'empreinte globale des neuf entrées avec tri lexical Linux est `60b2dece3d45704930aefc16b6f1b2f5c4876cda2d6371716d1f5bc3f6c57fb3`. Sous Windows le tri insensible à la casse donne `90031d14999123330e62e5721f78da3f311a9eb81051a13eb06a1583ca2cc559`. Les neuf contenus ont été comparés octet par octet. Le test supplémentaire `frames_test.go` vérifie cinq décisions sur un canal Go en mémoire, hors image. Il peut être ajouté à une copie de travail jetable du contexte en présence de l'ELF vérifié, puis lancé par `go test -count=1 ./...`.

```bash
python3 -I -B context.py "$CONTEXTE"
python3 -I -B test_reconnect.py
az acr build --registry "$REGISTRE" --image "trg/d32-fresh:01" \
  --build-arg "REGISTRY=$REGISTRE.azurecr.io" "$CONTEXTE"
python3 -I -B render.py --run "$RUN" --node "$NODE" \
  --registry "$REGISTRE.azurecr.io" --digest "$MANIFEST_AMD64" --out "$DOSSIER"
```

Le nom de l’essai doit respecter `trg32-fresh-[au]-NN`. Le digest fourni est celui du manifeste de plateforme vérifié dans le registre. Dans l’environnement AKS privé déjà approuvé, transmettre les fichiers générés, les empreintes, les cinq variables d’identité habituelles `KUBE_SYSTEM_UID NS_UID JOURNAL_NS_UID NODE_UID BOOT_ID` et le reçu `leaf.json` correspondant au même boot. Lancer `bash run.sh pilot.json leaf.json dry`, puis `bash run.sh pilot.json leaf.json execute`. La recette de sauvegarde et le retrait des seuls objets de l'essai suivent la procédure du contrôle par feuille. Les deux copies sont relues avant retrait. Les clés et identités brutes restent privées.

```bash
python3 -I -B replay.py "$REFERENCE" --manifest-sha "$SHA_REFERENCE" --reference
python3 -I -B replay.py "$NOUVEL_ESSAI" --manifest-sha "$SHA_NOUVEAU" --digest "$MANIFEST_AMD64"
```

Le lecteur n’accepte pas le digest historique pour le bras corrigé. Les contrôles de référence sont d'abord réappliqués. L'audit refait ensuite l’ordre des traitements, leur génération et l’expiration à partir des horodatages. Un état ambigu, une incompatibilité de sujet ou une lacune de trace empêche la conclusion. Une violation applicative cohérente est conservée et signalée par `application_rule_violation`.

Chaque entrée de `application` sépare l’ensemble des créneaux, les appels d’écriture commencés strictement entre les bornes d'activation du refus et de la levée et les créneaux effectivement commencés après la levée. Le champ `sent` désigne la présence de l'horodatage avant appel d’écriture. Les erreurs à cette étape sont décomptées séparément. `received` exige une trace du récepteur. `accepted` exige sa décision positive. `success` est le retour réussi enregistré par la sonde, `in_time_success` ajoute la vérification explicite de la borne de 130 ms. Aucun résultat de cette étude ne rejoint les dénominateurs des campagnes historiques.
