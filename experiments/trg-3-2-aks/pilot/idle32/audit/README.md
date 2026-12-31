# Rejeu et clôture de C14 et C15

Ces deux acquisitions ont une image de sonde commune au client, à la cible et au témoin. Son digest est `sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b`. Chaque acquisition a son propre journal, sa nouvelle identité, son état initial vide et ses propres clés. Les contrôles portent sur le même Pod avant et après deux retraits entrecoupés d’une réautorisation. Ils ne mesurent pas la communication avant création.

## Rejeu privé individuel

Dans ce répertoire, avec Python 3.11+ et cryptography, fournir le répertoire privé de l’acquisition et les SHA-256 effectivement relus dans les deux copies indépendantes de l’archive et du préfixe.

```powershell
& $py -I -B replay_idle.py $dir --copies $archiveA $archiveB --prefix $prefixA $prefixB
```

La sortie JSON de cette commande est privée. Le rapprochement public des deux acquisitions utilise le répertoire frère `paired/`. Le lecteur exige un registre de fragments complet, des archives identiques, les scripts associés, les horodatages et journaux signés, les trois noms de plans, les UID, les digests et les identités runtime des huit conteneurs. Les critères de `live120` sont conservés pour une fenêtre de 216 s, huit flux à 4 Hz, le premier résultat à 180 ms, une observation de plus de 120 s par flux après le retour de la confiance et une incertitude maximale de 5 ms. Il faut distinguer le résultat global de l’instrument historique, la continuité après décision et la continuité à partir de la réouverture locale.

Le champ `idle01.received_and_echoes` relie les tentatives au numéro de séquence et aux horodatages monotones encadrés sur un même démarrage du nœud. Les écritures dans la première période de refus sont retenues seulement quand leurs deux bornes sont strictement entre les deux activations. Une arrivée à cheval sur la réouverture reste incertaine. Les réceptions après échec client, émissions d’écho et arrivées en retour sont distinctes. Un délai dépassé reste dépassé même si une réponse arrive ultérieurement. Un écho indique un traitement du protocole de sonde, sans démontrer une opération métier. Les compteurs de refus sont sans objet sur les flux témoins. Le relevé n’établit pas à lui seul quel composant a empêché un paquet de passer.

## Clôture bornée

`CloseIdle.ps1` réemploie le transport privé et les reçus du banc. Le répertoire est `reassembled/close-c14/` ou `reassembled/close-c15/`. Après Snapshot, relire les deux copies de `snapshot.tar` avant Quiesce. Si le retrait natif est certifié, relire les deux copies de `retire.json` avant Access. Le reçu est `access.txt`.

Si le retrait est refusé et aucun reçu de retrait n’existe, Inspect contrôle uniquement les montages en lecture seule et les métadonnées des six épingles de la cible. Il vérifie l’UID de maintien, les marqueurs et l’état durable, sans retirer les épingles. Pour C14, les deux relectures de `inventory14.json` conditionnent Kept et son reçu `access-kept14.txt`. Remplacer 14 par 15 pour C15. Ni le détachement des programmes ni la disparition du cgroup ne sont certifiés par ce chemin. Toute incohérence arrête la procédure.

Les deux voies conservent les journaux et les secrets. Après vérification du retrait des permissions, `Restore-TrgIdleTemplates` rétablit uniquement les six modèles techniques initiaux avec contrôle des UID, des versions et des spécifications. Les cibles inactives ne sont pas modifiées. Le reçu `restored-idle.json` est privé.

## Tests sans cluster

```sh
python3 -I -B test_audit.py
```

Les tests exigent Bash et jq. Sous PowerShell, `./test_close.ps1` contrôle les reçus Kept, leur ordre et l’identité d’essai. Ces validations logicielles n’entrent dans aucune mesure.
