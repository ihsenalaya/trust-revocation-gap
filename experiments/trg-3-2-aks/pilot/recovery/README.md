# Reprise TCP après 11 s d’inactivité volontaire sur AKS

**Sur les deux nœuds, le serveur d’origine ferme la session inactive après environ quatre secondes. Le lecteur corrigé conserve la même session pour les 40 demandes suivantes.** Le [diagnostic de C11](DIAGNOSTIC.md) explique pourquoi ces contrôles ont été réalisés. Cette expérience technique concerne la sonde de réception. Elle n’utilise ni décision de confiance ni filtrage TRG.

## Résultats vérifiés

[Table des quatre contrôles](results/idle11.csv) et [empreinte SHA-256](results/idle11.csv.sha256). Un Pod par condition et par nœud, sans chevauchement. La colonne « reprise » porte sur les 40 créneaux suivants, y compris les créneaux déjà fermés.

| Ordre | Nœud | Récepteur | Avant | Reprise sur la même session | Créneaux déjà fermés | Inactivité avant fermeture du serveur | Témoin continu | Connexions neuves |
|---:|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | 0 | Original | 20/20 | 0/40 | 39 | 4,003849 s | 104/104 | 2/2 |
| 2 | 0 | Corrigé | 20/20 | 40/40 | 0 | Sans expiration | 104/104 | 2/2 |
| 3 | 1 | Corrigé | 20/20 | 40/40 | 0 | Sans expiration | 104/104 | 2/2 |
| 4 | 1 | Original | 20/20 | 0/40 | 39 | 4,003562 s | 104/104 | 2/2 |

Chaque essai commence avec 20 échanges et suspend ensuite les seules émissions du flux étudié pendant 44 créneaux de 250 ms, soit 11 s. Les départs planifiés de la dernière requête avant la pause et de la première après la pause sont espacés de 11,25 s. Ces créneaux silencieux sont explicitement exclus des tentatives. Chaque réponse doit correspondre à la première émission et arriver dans les 180 ms. La cadence est de 4 Hz pendant 26 s. Le témoin reste actif. Les deux ouvertures neuves interviennent aux créneaux 70 et 90.

Sur chaque version originale, la première tentative de reprise indique une rupture, suivie de 39 créneaux sans émission. Le champ `server_end` est le motif de sortie côté lecteur. Pour la version corrigée, `reset` suit la dernière réponse lorsque le client ferme volontairement la socket au terme de l’essai. L’ancienne version indique `timeout` pendant la pause. La colonne `idle_timeout_from_last_response_ns` reste vide quand cette expiration n’a pas eu lieu.

Une autre socket subit une fermeture explicite par `shutdown` avant son créneau 84. La rupture est détectée dans les quatre essais. Les deux images continuent donc à signaler une fermeture réelle. L’essai ne reproduit pas une perte de paquets. Le contrôle complémentaire de cadence encadre l’UTC par deux lectures monotones. L’amplitude maximale calculée sur la fenêtre est de 13 630 ns. Il ne s’agit pas de la préqualification longue du protocole TRG.

## Portée de la correction

Le changement de [context.py](context.py) préserve le délai initial de quatre secondes avant la première trame valide. Sur une session déjà établie, le lecteur peut patienter jusqu’à la fin de la fenêtre d’observation avec sa marge terminale. Le client conserve son délai de réponse. Aucun renouvellement automatique de la socket.

La cible, le client et le témoin technique sont dans un seul processus Python d’un Pod sans jeton ni volume, avec uniquement des sockets IPv4 sur la boucle locale. Le client de contrôle appelle la méthode `Peer.receive` importée de l’image, avec un journal en mémoire et des rôles de test. Chaque réponse est vérifiée avec son numéro, son nonce, le jeton de la session et l’identité du répondeur. Une seule session initiale est autorisée par flux persistant.

Les deux contrastes par nœud valent chacun +40 succès sur 40 créneaux, soit +100 points de pourcentage. Les 40 créneaux d’une session sont dépendants. Les deux nœuds et un seul ordre par nœud ne permettent pas une inférence populationnelle fiable. La pause d’émission évite volontairement l’accumulation de données TCP. **Le devenir des trames en attente pendant une révocation réseau, l’acceptation applicative et la récupération du chemin TRG complet restent à vérifier séparément.** Le contrôle ne démontre ni l’efficacité de l’agent eBPF ni une continuité de service sous retrait.

## Sources et preuves

La tâche de construction ACR `dd4f` a produit le manifeste de correction `sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b` pour la sonde. L’empreinte du contenu du contexte est `8489df3101de48cf3b2b34a19e40a53cdcef51f40992b085b4172511bd42f7e2`. Les empreintes des deux scripts de réception, des images effectivement employées et des captures privées sont dans le CSV. Le contrôle embarqué [check_probe.py](check_probe.py) n’entre dans aucun dénominateur.

Le lecteur vérifie avant retrait les deux sauvegardes relues, l’UID, le manifeste effectif, le démarrage du nœud, la sécurité du Pod et l’intégralité des échanges. La commande de retrait cible le seul Pod arrivé au terme de son exécution avec préconditions UID et resourceVersion. La projection hors ligne recoupe chaque capture conservée avec son reçu de double relecture, son démarrage et le constat de retrait, puis exige les mêmes identités de nœuds et de démarrage par paire. Elle ne relit pas elle-même les comptes distants. La vérification publique contrôle le CSV et son empreinte sans reconstituer les preuves privées.

## Reproduction hors cluster

```bash
python3 -I -B test_bench.py
python3 -I -B test_publish.py
python3 -I -B publish.py --out results --check
python3 -I -B publish.py --private "$captures" --out results --check
```

Le test local utilise des sockets TCP éphémères uniquement sur la boucle locale et des fichiers temporaires isolés. Le dernier appel requiert les quatre dossiers privés `old0`, `new0`, `new1`, `old1`. Une nouvelle projection s’écrit avec `--write` dans un dossier distinct. Le script refuse tout remplacement de fichier différent.

Pour examiner le contexte et rendre les manifests hors ligne, utiliser des chemins privés neufs.

```bash
python3 -I -B context.py "$context"
python3 -I -B render.py --trial "$trial" --registry "$registry" \
  --digest sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b \
  --nodes "$node0" "$node1" --out "$controls"
```

L’exécution sur cible est réservée au laboratoire épinglé, avec un nouvel identifiant de test. [Loop.ps1](Loop.ps1) réutilise le transport privé déjà autorisé. `Invoke-TrgRecoveryStep` attend `Root32`, `Directory`, `ClusterUID`, `NamespaceUID` du namespace de contrôle et `Inventory` pour les deux nœuds. L’étape `Run` effectue le contrôle serveur à blanc puis lance et collecte une condition. Les étapes `Start` et `Fetch` sont aussi séparables. Après sauvegarde et relecture des deux copies du fichier privé, l’étape `Release` avec `CopyA` et `CopyB` vérifie les empreintes et le reçu avant retrait. Les anciens noms et identités ne doivent jamais être réutilisés pour écraser un essai.
