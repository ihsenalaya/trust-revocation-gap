# C16 sur le nœud A et C17 sur le nœud B

Les deux exécutions disposent de périmètres et de journaux propres. La sonde applicative est identifiée par `sha256:168aea61abbc8fe13c7d9e0f3c48ecffdfbe6c07c6807d5c2a741870377200a8`. Les autres images sont contrôlées contre les digests du lanceur. Le lecteur réemploie le code vérifié par empreinte de C14 et C15 puis vérifie la référence et l’affectation du nœud. Les intervalles, délais, sens du trafic, séquences et contrôles temporels restent ceux de ces deux acquisitions.

## Vérification individuelle

Lancer depuis ce dossier après les relectures des deux préfixes puis des deux archives.

~~~powershell
& $py -I -B replay_idle.py $dir --copies $archiveA $archiveB --prefix $prefixA $prefixB
~~~

Conserver la sortie JSON complète en privé dans `replayed-mixed.json`. Le lecteur exige les huit identités runtime, les trois sondes, les générations et les décisions signées. Les montages de l’autorisation temporaire doivent correspondre à la session. Les conteneurs client et cible ne peuvent que lire cette autorisation.

La vérification de chaque journal de sonde couvre toutes les lignes originales, leurs empreintes, leur ordre, leur horloge et leur clôture. Les événements `app_issue` et `app_result` sont reliés au message, à la séquence, au rôle émetteur ou destinataire et au jeton. L’analyse TCP utilise ensuite en mémoire la liste des événements de transport, sans les deux événements applicatifs. Aucun numéro de ligne ni aucune empreinte ne change. Les succès de transport, les arrivées différées et les actions applicatives doivent être lus séparément. Le compteur `application_rows` ne prouve aucune acceptation. L’examen des opérations nécessite le lecteur applicatif distinct. La projection commune des deux nœuds est dans le répertoire frère `paired/`.

## Clôture et reprise

Charger `CloseMixed.ps1`. Utiliser `Invoke-TrgMixedClose` avec les arguments de C14/C15 et les UID et reçus du nouveau périmètre. La séquence exige Snapshot puis les deux relectures de `snapshot.tar` avant Quiesce. Après retrait natif confirmé et sauvegarde de `retire.json`, utiliser Access. Si le retrait natif échoue sans reçu, le chemin Inspect et Kept exige l’inventaire en lecture seule et sa double relecture. Le répertoire est `reassembled/close-c16/` ou `reassembled/close-c17/`. Kept conserve les épingles et ne confirme aucun détachement.

Avant le retrait natif et en cas de repli avant la suppression du seul Pod de maintenance, les contrôles vérifient les identités Kubernetes, l'absence de Pods protégés, de clients et d'agent, le montage et l'image de maintenance. `clear-permit` exige l’UID de la cible et de son namespace. Une erreur ou une sortie inattendue arrête le retrait. Le reçu `permit-c16.txt` ou `permit-c17.txt` de Quiesce ou Kept atteste le retour de la commande sur une autorisation supprimée ou déjà absente. Sauvegarder `PermitFile` selon `PermitSHA256` avec les autres reçus. Le journal de décision et les preuves de mesure sont conservés.

`Restore-TrgMixedTemplates` rétablit uniquement les six modèles techniques initiaux après vérification de l’autorisation retirée, du retrait des permissions, des journaux, des UID et des quatre ajouts à restaurer. Le reçu local est `restored-mixed.json`. Aucune cible antérieure n’est modifiée.

## Tests hors cluster

~~~powershell
wsl -- bash -lc 'export PATH=$HOME/.local/bin:$PATH; python3 -I -B test_audit.py'
./test_close.ps1
~~~

Le premier appel utilise Python, cryptography, Bash et jq. Les données de ces tests ne contribuent à aucune acquisition.