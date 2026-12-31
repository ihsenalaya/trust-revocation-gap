# C08 — relecture après refus sur le premier hôte

Ce contrôle indépendant utilise la variante [Renewal2](../renewal2/README.md) et conserve les critères TCP de C06. Le digest de l’agent est épinglé dans `run.py`. Le contrôleur, l’ATA, l’image applicative, le garde, les permissions et tous les UID de portée restent ceux de C06. Le suffixe du plan, le nouvel UID de Pod et le chemin de ses propres épingles distinguent la tentative. Le premier hôte est celui du modèle d’origine. Ce contrôle ne remplace ni C06 ni l’interruption [C07](../recover07/README.md) et ne qualifie pas le second hôte.

## Avant l’activation

Les chemins privés des trois tentatives doivent être des dossiers frères. Le chemin de sortie `trg32-pilot-c-08-run` doit être neuf. Les six paires de SHA-256 sont issues de relectures indépendantes dans les deux copies. Les fichiers à renseigner, dans l’ordre des options ci-dessous, sont les suivants.

| Option | Tentative | Pièce |
|---|---|---|
| `--capture` | C06 | `reassembled/capture.tgz` |
| `--snapshot` | C06 | `reassembled/close-c06/snapshot.tar` |
| `--inventory` | C06 | `reassembled/close-c06/inventory06.json` |
| `--incident` | C07 | `log-start/capture.tar` |
| `--pre` | C07 | `recover/snapshot07.json` |
| `--restore` | C07 | `recover/restore07.json` |

Depuis `pilot/resume08` avec Python et la dépendance Ed25519 du lecteur 3.2, exécuter hors cluster les tests et le rendu. Le dernier argument image doit être la référence ACR privée complète déjà épinglée.

    python -I -B test_resume.py -v --prior "$C06"
    python -I -B run.py seed --prior "$C06" --dest "$C08" --agent "$IMAGE" --capture "$CA" "$CB" --snapshot "$SA" "$SB" --inventory "$IA" "$IB" --incident "$BA" "$BB" --pre "$PA" "$PB" --restore "$RA" "$RB"

Le superviseur autorisé transmet les quatre entrées `check.sh settings.json inventory.json basis.json` et exécute `bash check.sh` avec `KUBE_SYSTEM_UID`. La lecture exige la génération révoquée 197, l’ancre, le canal, les deux politiques, les trois plans en attente vides avec les versions C07, l’absence de Pods et des droits temporaires, les deux identités de nœuds, le modèle C06 parfaitement identique et les empreintes des sept spécifications normalisées à zéro relevées avant le rétablissement C07.

Conserver l’unique ligne JSON privée dans `prefix.json` avec LF et deux sauvegardes relues avant de l’utiliser.

    python -I -B run.py bind --directory "$C08" --prefix "$C08/prefix.json"

## Activation et collecte par le superviseur

Transmettre exactement la liste imprimée par `bind` pour `bash start.sh`, avec `KUBE_SYSTEM_UID`, `PREFIX_A_SHA256` et `PREFIX_B_SHA256` tirés des relectures. Le démarrage recommence tout le contrôle. Il n’écrit ni plan vide ni nouveau sélecteur. Il demande au contrôleur natif une autorisation fraîche, de génération et de version supérieures, avec l’ATA appliquée et la levée des deux règles. L’agent est borné au nouvel UID et son reçu porte `trg32-pilot-c-08`. Le plancher de génération reste dans le répertoire durable existant. Toute anomalie bloque la suite et les pièces de démarrage, y compris les échecs, restent privées.

Conserver l’archive de démarrage sous `log-start`. Seulement après `activated` et sortie zéro, envoyer la liste `drive` imprimée, avec les fichiers de démarrage et le `plan.py` 3.1 prévu, pour `bash drive.sh`. Conserver la réponse sous `log-drive` et exiger `issued` et sortie zéro. Les hypothèses de cadence, de barrière et de délai des huit flux sont inchangées.

Le rendu initial inclut `capture.sh` et `read-part.sh`. Employer le transport de C06 avec les mêmes pièces d’entrée et les fragments `trg32-pilot-c-08-archive-<index>`. Conserver les parties et leurs métadonnées dans `parts`. La reconstitution vérifie les empreintes et l’ordre des parties.

    python -I -B transport.py assemble 8 "$C08"

## Clôture

Le superviseur conserve les pièces brutes hors dépôt. La fonction suivante réemploie le transport privé et exige deux relectures de chaque preuve concernée.

    . "$Root32/pilot/resume08/Close08.ps1"
    $cc = @{ Directory=$C08; ClusterUID=$ClusterUID; Root32=$Root32; CopyA=$captureA; CopyB=$captureB; Python=$Python }
    $snapshot = Invoke-Trg08Close @cc -Stage Snapshot

Sauvegarder et relire le `snapshot.tar` sur les deux comptes, puis transmettre les deux empreintes du tar complet.

    $cc.SnapA = $snapA
    $cc.SnapB = $snapB
    $receipt = Invoke-Trg08Close @cc -Stage Quiesce

Un retrait natif certifié et sauvegardé permet `Invoke-Trg08Close @cc -Stage Access -RetireA $a -RetireB $b`. En cas de refus natif constaté, conserver son motif et vérifier l’état réel avant `Invoke-Trg08Close @cc -Stage Inspect`. Le lecteur de secours vérifie un unique ReplicaSet actif pour le Pod cible, les éventuels anciens ReplicaSets à zéro, les quatre répertoires d’UID, les trois marqueurs et les six entrées propres à C08. Après double sauvegarde de `inventory08.json`, utiliser `Invoke-Trg08Close @cc -Stage Kept -InventoryA $a -InventoryB $b`. Le retrait des droits sous préconditions d’UID et de version ne certifie alors ni le détachement ni la destruction des cgroups. Aucun historique n’est supprimé.

## Vérification facultative des métadonnées résiduelles

L’outil `pins.py` vérifie les inventaires antérieurs en privé. Sans observation supplémentaire, le résultat `metadata_rechecked=false` concerne uniquement les pièces archivées.

    python -I -B pins.py --prior "$C06"
    python -I -B pins.py --prior "$C06" --observer > "$PRIVATE/observe.py"
    python -I -B pins.py --prior "$C06" --observed "$PRIVATE/observation.json"

Le programme émis par `--observer` s’utilise pendant la vacance du périmètre, avant le démarrage de C08. Reprendre le Pod et les trois montages de lecture seule de [l’inspection C05](../direct/inspect05/README.md) avec le même hôte, le même démarrage et le même digest. Les variables attendues sont `EXPECTED_BOOT` et `PIN_UIDS`. Cette dernière reprend exactement les trois UID de cibles de C04, C05 et C06 séparés par des virgules. Aucun jeton, capacité Linux supplémentaire ou accès aux PID de l’hôte n’est requis. Le lecteur exige deux observations identiques à au moins une seconde d’intervalle et la concordance des quatre entrées de C04 et des six entrées de chacun des deux autres répertoires. Il inventorie les métadonnées par nom sans ouvrir les objets épinglés. Il ne prouve ni quel programme est chargé, ni la destruction du cgroup, ni le détachement des liens.

Après C08, si un inventaire de conservation C08 a été validé, ajouter à chacune des trois commandes `--after "$IA08" "$IB08"`, avec les empreintes des copies d’`inventory08.json`. Ajouter à `PIN_UIDS` l’UID de la cible C08 en dernière position. Le contrôle exige alors les 22 entrées. Conserver les observations brutes en privé et retirer le seul Pod de lecture sous préconditions d’UID et de version après vérification des deux sauvegardes.
