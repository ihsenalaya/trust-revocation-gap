# Contrôle H05-event

Cette variante HTTP05 utilise un signal de changement de la source, une relecture complète de la preuve et une livraison par le Pod lecteur. La qualification compare successivement eBPF seul, absence de filtre, puis eBPF avec NetworkPolicy. Elle reste hors dénominateur des séries historiques et des comparaisons NeuVector. Le mode `passive` conserve le pont en lecture seule. La sonde et l'activation eBPF sont dans le banc HTTP. Le lecteur ne confond pas cette activation avec une notification de l’agent hôte.

## Reconstruction locale

Depuis la racine de l’expérience 3.2, utiliser Python avec `cryptography`. Les deux commandes suivantes n’accèdent ni au cluster ni au registre.

```sh
python3 -I -B pilot/notify/test_notify.py
python3 -I -B pilot/notify/test_review_event.py
```

La seconde commande reconstruit dans un dossier jetable l’édition à partir du [verrou HTTP05](../selective/HTTP05.lock.json), dérive les trois images par leurs empreintes déjà publiées et rend chaque configuration dans un processus neuf. Elle ne crée aucune observation. Pour vérifier une édition privée déjà assemblée, ajouter `--root "$EVENT"` à cette seconde commande.

Pour conserver une édition locale, utiliser deux emplacements neufs et privés. Le répertoire `BASE` doit exister vide avant l’étape `edition`. Le répertoire `EVENT` sera créé par `derive.py`. Le verrou d'origine détermine les seuls fichiers à vérifier et à reprendre. Un fichier ajouté ultérieurement au répertoire source ne rejoint pas automatiquement cette édition.

```sh
mkdir "$BASE"
python3 -I -B neuvector/live/health/build.py edition "$BASE" --root . \
  --checker sha256:36907099a68ddf8ce0cd92bb784453d6c5a0e040aaec20c5dd2d27d2c31b328e \
  --http sha256:82b49b20a40925837d22a10cde245744111633cb7fdd8cb39487c0e297b5f7a9 \
  --elf 853b8333f2d644c7198d74fe43e2b3bf09bb4314d5e6867b4f7699782b9a2743
cp pilot/selective/HTTP05.lock.json "$BASE/"
python3 -I -B pilot/notify/derive.py --private-root "$BASE" --out "$EVENT" \
  --lock-sha256 852b1557f175791cad162e9bdae027ac087b522593999ea3a1e5d439f12e7c62 \
  --images sha256:f20ce2bf41a4e8cf8986598f76a1fe92653d4adfa220154b801e6700d94a2042 \
  sha256:788bb6f23d6f7b138da2738eb38201517dc97aabbd9f5efce47b5c2920c235bf \
  sha256:4de4a61c0ca389f9c2dffb22eeea273308af5e41f440da91b42d45b9c8352253
python3 -I -B pilot/notify/review_event.py --root "$EVENT" --observer passive --aks "$AKS31"
```

Le verrou résultant `notify.lock.json` doit avoir l’empreinte `479ca2d95ef39045176db5e56fa523f9eb563215155e1e5127e6fdb5a9dbc561`. L'ordre des images est source, opérateur de décision seule, opérateur combiné. La vérification sans archives précise `offline_render_only`. Omettre `--aks` dans ce seul mode si le lecteur historique P2 est indisponible. Le champ `reader_31_checked` vaut alors faux.

## Rendu des trois configurations

Le projet contient deux modules `relay.py`. Un import non qualifié peut charger le service Unix de NeuVector. Le lanceur local vérifie toute l'édition, puis charge explicitement `pilot/contribution/relay.py` avant les lecteurs. Il ne modifie aucun fichier d'entrée. Les chemins de sortie des rendus doivent être neufs et distincts.

```sh
python3 -I -B pilot/notify/invoke_event.py --root "$EVENT" render \
  --run nv32h-01-1 --nodes "$node0" "$node1" --registry "$registry" \
  --campaign contrast-h05-event --observer passive --out "$first"
python3 -I -B pilot/notify/invoke_event.py --root "$EVENT" render \
  --run nv32h-01-2 --nodes "$node0" "$node1" --registry "$registry" \
  --campaign contrast-h05-event --observer passive --out "$second"
python3 -I -B pilot/notify/invoke_event.py --root "$EVENT" combined \
  --run nv32h-01-1 --nodes "$node0" "$node1" --registry "$registry" \
  --campaign contrast-h05-event-c --observer passive --out "$third"
```

Les deux premiers scripts `run.sh` ont pour empreinte `eedd2d9ad72a93853794507a30c2a00a31308ec685a7af218c67147848fb9e8a`. Celle du troisième est `1fb9c2913c198cd6473a68af1ac2c0ef36662645ad572185cd485511edf6b9f1`. Les deux premiers cas ont des objets distincts et un script commun. Le bras sans filtre enregistre les décisions sans demander leur exécution.

Conserver les [préconditions HTTP05](../selective/README.md), les [droits du banc](../contribution/README.md) et les [contrôles du combiné](../contribution/combined/README.md), notamment les deux nœuds, les boots, la qualification du nœud cible, le mode d’observation et les montages de télémétrie autorisés. Le compte du lecteur dispose en plus de la seule lecture de `trg31-decision` dans `trg31-hc-a`. Deux lectures du journal de la tentative encadrent la lecture de l'ancre et du canal. Le retrait attend le statut opérationnel `pending` dans les deux premiers bras et `applied` dans le troisième. Le retour exige `applied`. Les trois noms physiques ne sont pas simultanément disponibles. La réutilisation exige des journaux, clés et UID distincts et la clôture contrôlée après les sauvegardes. Une seconde règle créée ultérieurement en état inconnu reste distincte de celle associée au retrait testé.

## Rejeu et chronologie

Fournir au lecteur les trois fichiers `dual.json` issus de la double relecture, dans l’ordre du rendu, avec `AKS31` désignant le dossier de référence qui contient `direct88/p2/p2analyze.py`. Les deux actions `replay` et `review` du lanceur donnent également accès aux lecteurs originaux, respectivement de la paire et du combiné.

```sh
python3 -I -B pilot/notify/review_event.py --root "$EVENT" --observer passive \
  --aks "$AKS31" "$first/dual.json" "$second/dual.json" "$third/dual.json"
```

Le lecteur exige trois archives distinctes et concordantes, les signatures, les témoins, la filiation des objets, la concordance des horloges et la comparaison à trois d’origine. Un code 3 indique une preuve refusée. Le code 0 atteste uniquement l’achèvement du calcul. Les verdicts, la référence exploitable ou non, les coûts et le statut du réseau combiné figurent sous `comparison`.

Sous `phases`, chaque intervalle est en nanosecondes. Le signal est prévu à +5 s et le retour à +65 s. `send_lag_ns` mesure le retard de lancement de la commande. L’émission signée et la fin du GET du témoin indépendant restent distinctes de l’instant où l’information est devenue accessible. Le signal de réveil lui-même ne figure pas dans ces pièces. `detection_from_issue_ns` utilise le marqueur `trg32_verified` associé au digest signé. Son absence produit une valeur nulle. `journal_from_decision_ns` encadre l’écriture du journal. `propagation_ns` va de la décision à la réception locale, et englobe notamment le chemin du contrôleur et la livraison au banc. `activation_local_ns` couvre la mise en œuvre locale après réception. Les intervalles se recouvrent, ils ne s'additionnent pas. Les comparaisons UTC entre processus gardent la marge de 5 ms à chaque borne. Le lecteur ne soustrait jamais les horloges monotones de nœuds différents.

La classification `under_one_second` porte sur le délai entre décision et activation locale. Elle reste indéterminée si l'intervalle chevauche une seconde ou si le mécanisme est absent. Le premier refus stable, sa confirmation et les succès résiduels restent séparés de cette classification. Les quatre flux de 320 créneaux sont des requêtes HTTP sur connexions neuves. Ces essais ne mesurent ni la reprise d’une socket persistante ni une attribution individuelle des pertes à un filtre.
