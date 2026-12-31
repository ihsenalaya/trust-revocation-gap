# HTTP05 sur AKS, huit paires nominales

Cette édition affecte 16 noms physiques à la matrice existante et deux noms à la qualification. Les positions 04 et 06 restent des témoins sans retrait. Les six autres paires contiennent une révocation puis une réautorisation par bras. Le plan conserve les nœuds, l’ordre des bras, les fenêtres de 5, 60 et 15 secondes, les 320 créneaux par flux à 250 ms, le délai HTTP de 180 ms et la tolérance d’horloge de 5 ms. Le premier bras nominal s’appelle `nv32h-01-1-h5`, le second `nv32h-01-2-h5`. Les noms `-h5q` sont réservés aux deux positions de la qualification de la paire 01. Les journaux HTTP04, R1 et R2 restent intacts.

## Reproduire les sources

Les commandes partent du répertoire `experiments/trg-3-2-aks`. Utiliser Python avec `cryptography`, Bash et des sorties privées neuves. Les entrées sont [les sources de la feuille HTTP05](../live/health/README.md), [le contrôleur sur notification](../../pilot/notify/EVENT_FR.md) et l’édition privée `h05-event` dont le manifeste SHA-256 est `479ca2d95ef39045176db5e56fa523f9eb563215155e1e5127e6fdb5a9dbc561`. Le test d’édition reconstruit ces derniers scripts à partir des sources publiques si l’option `--root` est omise.

```bash
python3 -I -B neuvector/http05/build.py http "$work/build-http05/http" "$work/http05-acr-http"
python3 -I -B neuvector/http05/build.py control "$work/ht05-notification/control" "$work/http05-acr-control"
```

Le premier contexte doit produire `692edf137164278a1d767c4dd1589b65ec4f889f8f2ea060c180eab2d23c9d60`, le second `9d2cfe01cf4421c424e7da5ac64e9371d0cd11e4233d0d5c8b0aa061d6331861`. La compilation du contrôleur reprend intégralement le Dockerfile de la variante événementielle. La compilation HTTP reprend les arguments `REGISTRY`, `CHECKER=sha256:36907099a68ddf8ce0cd92bb784453d6c5a0e040aaec20c5dd2d27d2c31b328e` et `ELF=853b8333f2d644c7198d74fe43e2b3bf09bb4314d5e6867b4f7699782b9a2743`. Les deux tables compilées associent exactement les mêmes 18 noms aux moteurs. Le test de santé sélectif et le programme embarqué restent ceux de HTTP05.

```bash
HTTP=sha256:fa78c7943b5c53e5aebf73b389f20a250015bbfb4d22355b066b2a548d50cc8b
CONTROL=sha256:e0cbe61abcfbb584463e0323ad9e4d9fe32ef08afb5706ec14edf576a9e2c66f
named="$work/h05-named"
python3 -I -B neuvector/http05/edition.py --root "$work/h05-event" \
  --out "$named" --control "$CONTROL" --http "$HTTP"
(cd "$named" && sha256sum --quiet -c SHA256SUMS)
```

L’empreinte du manifeste global est `f0f27942768fe1f712358468fe29f7d2888477ff18cf1f7be206ee475396fb16`. Le lecteur privé refuse tout écart, y compris les ajouts. Stocker les captures et les rendus en dehors de ce répertoire. La compilation seule ne prouve aucune observation d’AKS.

## Préparer une paire

```bash
live="$named/comparison/edition/neuvector/live"
python3 -I -B "$live/series.py" --phase comparison --campaign nv32h-h5 \
  --run nv32h-01-1-h5 --nodes "$node0" "$node1" --registry "$registry" \
  --http "$HTTP" --out "$captures/comparison-nv32h-01-1-h5-np8"
```

Répéter le rendu pour le bras 2 en changeant le nom et le dossier. Seul `series.py` est le lanceur du rendu nominal. `invoke.sh` est une dépendance textuelle du processus de mesure. Le script autonome refuse l’exécution directe. `--phase comparison` reprend le garde-fou `hc-deny-v1`. Les autres contrôles de [la série](../live/README.md) restent obligatoires, notamment la qualification des deux nœuds, les identités courantes, les deux relectures des archives, la fermeture du bras précédent, les conditions d’exclusivité, le pont autorisé et la disponibilité des noms protégés. Le pont vérifie d’abord les empreintes des modules effectivement montés. Il associe ensuite le plan du bras au seul processus appelé. Les sorties privées du pont restent indexées par UID de journal.

Pour le transport, utiliser `fetch.py`, `pull.sh` et `retire_ticket.py` du nouveau sous-arbre. Le `retire.ps1` historique copié dans cette édition contient encore l’expression régulière d’origine. Employer le chargeur externe `pilot/localnegative/Retire-Http05.ps1`, après contrôle de ses empreintes, si cette intégration est disponible. La clôture nominale interdit la libération du nom du journal. Conserver les preuves, y compris celles d’un bras invalide ou défavorable. Le traitement d’un nom de qualification exige ses propres preuves de préservation et un nouvel UID lors d’un éventuel réemploi.

Les trois configurations de qualification se rendent à part au moyen de `$named/qualification/invoke_event.py --root "$named/qualification"` avec `render` pour les deux premiers bras et `combined` pour le troisième. L’observation passive du pont ne fait aucun PATCH pendant cette qualification. La version dérivée avec un défi supplémentaire sur la boucle locale relève de son propre manifeste.

## Renouvellement et limites

L’alignement au rythme de la source ne modifie que l’origine de l’échauffement. Le contrôle préalable présélectionne un candidat récent du journal puis conserve la seconde lecture et toutes les conditions de fraîcheur. Une fois le Pod de lecture prêt, la remise utilise le même processus de relecture pour les renouvellements jusqu’au temps 71 s et pour les deux transitions. La fin de fenêtre conserve la voie initiale pour éviter une course avec la fin du lecteur. L’unique permission de lecture ajoutée est `get` de `trg31-decision` dans `trg31-hc-a`. Le lecteur relit le journal, l’ancre, le canal, puis à nouveau le journal. Le script parent vérifie encore les UID, les versions de ressource, la génération, l’état, l’image et le rattachement au déploiement. L’agent vérifie les signatures et les dates. La commande finale de remise au portail reste nécessaire. Si cette opération bloque, l’effet peut être tardif. Aucun acquittement ni nouvelle émission ne remplace l’échec.

## Rejeu et export

Le répertoire `captures` contient les dossiers `comparison-nv32h-01-1-h5-np8` et `comparison-nv32h-01-2-h5-np8` de la première paire, puis les suivants selon la même convention. Chaque `dual.json` contient deux copies indépendamment relues, leur empreinte et le nom de l’essai. L’origine indépendante des copies doit être établie par le transport. Le lecteur exige l’égalité octet par octet. Il ne se connecte à aucun compte et ne publie aucune donnée.

```bash
python3 -I -B neuvector/http05/report.py --tools "$named" --captures "$captures" \
  --aks "$aks31" --pairs 1 --out "$out" --write
python3 -I -B neuvector/http05/report.py --tools "$named" --captures "$captures" \
  --aks "$aks31" --pairs 1 --out "$out" --check
python3 -I -B neuvector/http05/report.py --public --pairs 1 --out "$out" --check
```

Les paires sont passées dans l’ordre sans doublon. Le regroupement privé exige les mêmes conditions et deux fenêtres disjointes par paire, sans réutilisation d’identité, de clé ni de trace. `--validate` ne produit aucun fichier. `--write` refuse de modifier un fichier existant. `--check` exige les octets et les empreintes attendus. Tout refus retourne le code 3. Le contrôle public se limite à la cohérence des tables, aux plans, aux empreintes et au recalcul du bilan. Il ne peut authentifier les signatures ou les identités privées.

- `h5-01.csv` conserve les dénominateurs, les verdicts, la censure, les fenêtres de sonde, les processus, les temps CPU et les pics de RSS du [lecteur nominal](../../results/nvhttp/export.py). Le pont est inclus dans le total NeuVector et détaillé séparément. La consommation de la charge TRG32 avec agent embarqué et celle des deux Enforcers avec leur activité de fond n’ont pas un périmètre strictement identique. Ce ne sont pas les coûts marginaux du seul filtre.
- `h5-01-delays.csv` contient deux lignes par bras sous retrait et une seule ligne sans transition par témoin. Les coûts de fenêtre sont recopiés pour vérifier les liaisons. Ne pas les sommer entre retrait et restauration. `nv_action_cpu_ns` isole le temps CPU de traitement de l’action. `nv_lookups` compte les cycles de relecture après PATCH.
- Le signal est le créneau prévu à 5 ou 65 s. `send_lag_ns` isole le décalage d’émission. Les intervalles `decision_from_send` et `decision_from_signal` distinguent l’émission effective du créneau prévu. La relecture du journal et les marqueurs de détection sont ceux du [lecteur événementiel](../../pilot/notify/review_event.py).
- Pour TRG32, la commande est la réception de l’enveloppe par le processus de la cible. `activation_from_decision` encadre la mise à jour locale. Pour NeuVector la commande est l’intention du PATCH. `observed_from_decision` s’arrête à la fin de la relecture. Le détail du pont reprend [les trois contrôles de filiation de sept lectures chacun](../../results/nvdelay/replay.py) et admet les relectures de confirmation réellement prévues par le protocole, une à huit après PATCH. Le groupe de cinq lectures parallèles compte pour sa durée murale.
- Les différences entre domaines UTC utilisent une marge de 5 ms par horloge. Les bornes locales exploitent les échantillons monotones du même processus. Le premier délai réseau décrit la fin du premier élément d’une série de cinq. La confirmation est la fin du cinquième. La restauration exige cinq succès. Une valeur négative reste visible. Une cellule vide n’est ni un zéro ni une réussite implicite. Aucune attribution de paquet à une règle n’est déduite d’un timeout.

## Tests locaux

```bash
python3 -I -B neuvector/http05/test_http05.py --work "$work" --aks "$aks31"
python3 -I -B neuvector/http05/test_report.py --tools "$named" --aks "$aks31"
```

Omettre `--work` ou `--tools` si les contextes privés n’existent pas. Seuls leurs tests respectifs seront ignorés. Les tests de schéma travaillent en mémoire sur des valeurs arbitraires. Ils ne produisent aucune donnée expérimentale.
