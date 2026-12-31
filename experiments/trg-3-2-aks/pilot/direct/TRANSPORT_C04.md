# Capture privée et retrait du pilote C04

L'identifiant de portée Kubernetes reste celui du journal C02. La reprise C04 possède son propre reçu `retry.json` et doit être classée séparément de C02 et C03. Les commandes ci-dessous n'installent pas de composant. Leurs entrées, sorties et identifiants sont privés. Ne jamais coller le contenu des fragments dans un compte rendu.

## Relecture des fragments

1. Conserver la sortie de capture complète. Isoler les lignes JSON de type `trg32-private-tgz` dans `parts.jsonl`, dans leur ordre d'émission. Si une ligne est absente, ne pas inventer d'UID.
2. Transférer `read-part.sh`, `parts.jsonl` et `inventory.json` dans chaque appel autorisé au cluster. Avec `KUBE_SYSTEM_UID` épinglé, exécuter `bash read-part.sh 0` puis les index consécutifs jusqu'à `parts - 1`. Une invocation rend une ligne de 320 000 caractères au plus. Conserver exclusivement cette ligne sans BOM dans le fichier privé correspondant, de `0.b64` à `N.b64`. Toute sortie tronquée invalide ce transport. Reprendre uniquement la lecture du fragment concerné.
3. Depuis ce répertoire de scripts, exécuter les vérifications hors cluster.

```bash
python3 -I -B parts.py "$fragments" "$destination_neuve"
python3 -I -B recovery_c04_verify.py "$c04" "$destination_neuve/capture" "$c03"
```

Le premier outil reconstruit `capture.tgz`, recontrôle son SHA-256, l'inventaire des membres, leurs empreintes respectives et les identités de base. Le reçu `transport.json` porte sur le transport seul. Les fichiers vides effectivement produits restent vides. Le second contrôle la filiation des journaux, sans décider du confinement réseau. Tout échec est conservé. Ne jamais interpréter le seul transport comme la qualification d'un pilote.

## Retrait sous conditions

Conserver le tar compressé, les reçus de transport, la reprise, les deux préfixes et l'inventaire dans chaque copie. Vérifier les deux relectures indépendamment. Avant le retrait, terminer toutes les observations encore nécessaires sur le pilote actif. Le Pod de maintenance ne demeure disponible que pendant la période prévue pour cette fonction.

1. Définir `COPY_A_SHA256` et `COPY_B_SHA256` avec les empreintes des deux `capture.tgz` relus. Maintenir `KUBE_SYSTEM_UID`. Pour `bash close-snapshot.sh`, fournir les fichiers privés settings.json, inventory.json, status.json, guard.json, agent-created.jsonl et driver.json de capture, ainsi que transport.json et retry.json de C04. Cette commande rend un tar d'inventaire en Base64, sans toucher aux objets. Décoder, sauvegarder et relire ce tar sur les deux comptes.
2. Dans une extraction neuve de cet inventaire, ajouter `close.sh` et `../retire.sh` d'origine sous son nom `retire.sh`. Définir `SNAP_A_SHA256` et `SNAP_B_SHA256` avec les SHA-256 du **fichier SHA256SUMS** des deux copies d'inventaire. Conserver les variables précédentes. Lancer `bash close.sh quiesce`. Il vérifie l'appartenance, met à zéro les seules cibles de ce pilote, retire l'agent puis appelle le mécanisme de retrait natif. Seul un succès explicite fournit le reçu `retire.json`. En cas de refus, ne pas effacer de pin ou fabriquer un reçu.
3. Après preuve du retrait, sauvegarder le reçu puis relire les deux copies et ajouter `RETIRE_A_SHA256` et `RETIRE_B_SHA256` avec leurs SHA-256. Dans le même périmètre, lancer `bash close.sh access`. Ce mode vérifie les identités et retire les droits temporaires. Il ne détruit ni les namespaces, ni les traces, ni le journal, ni les ConfigMaps segmentées.

Les trois groupes d'empreintes proviennent de relectures réalisées hors du cluster par le superviseur. Les scripts ne disposent pas de droits sur les comptes de stockage.

## Contrôles locaux

```bash
python3 -I -B test_parts.py
python3 -I -B test_close.py
shellcheck close-snapshot.sh close.sh read-part.sh
```

Le transport fictif assure l'absence de contact avec un client Kubernetes réel lors de ces tests. Il ne prouve aucune activation en noyau.
