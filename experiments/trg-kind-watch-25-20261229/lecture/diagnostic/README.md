# Diagnostic isolé des huit flux 2.5

Cet instrument éprouve la fin des watches Kubernetes. Il ne crée ni ATA ni opérateur. Il ne révoque rien et n’inscrit aucune tentative dans le journal scientifique. Un succès de ce diagnostic ne démontre ni blocage réseau ni efficacité de TRG.

Le [premier passage](../export/d01/resume.json) est refusé avec le code 2. La première création de règle a précédé la première réponse HTTP malgré 139 réponses valides sur 139. Le [second passage](../export/d02/resume.json) impose cinq réponses initiales avant la création et obtient 169 réponses sur 169. Les originaux et les deux versions du diagnostic sont conservés séparément. La version utilisée pour D01 se trouve dans [d01](d01/instrument25.py).

## Exécution privée

La commande doit être exécutée sous le verrou externe de session, sur la copie gelée de la phase `instrument`. `CONTINUATION` désigne son répertoire absolu `continuation`. `PYTHON` est le chemin de Python 3.12.16 sous WSL. Depuis ce dossier, avec un identifiant neuf jamais utilisé, lancer

```sh
TRG_LANE=p2 "$PYTHON" -I -B instrument25.py "$CONTINUATION" IDENTIFIANT_NEUF
```

Le programme prend lui-même le verrou `tmp/lock` via `lab.activate`, vérifie les entrées, la version, le journal et la cible dédiée. Il utilise le contexte et le kubeconfig explicites du laboratoire et le proxy de boucle locale. Il n’emploie que l’image Python préchargée, vérifiée par le verrou OCI, avec `imagePullPolicy=Never`. Le namespace aléatoire du diagnostic reçoit un quota et un compte de service sans montage de jeton. L’UID et les labels sont contrôlés, les retraits utilisent une précondition d’UID. Les originaux restent sous `$CONTINUATION/tmp/watch25-d01`. Ils ne sont pas destinés à la publication.

Le serveur HTTP relève d’un Deployment et d’un ReplicaSet. Il répond par son UID au client installé sur l’autre worker. La NetworkPolicy n’a aucun Pod correspondant à son sélecteur. Sa création, la modification d’un label de métadonnées et son retrait sont rapprochés des événements de son UID. Les flux CNP, CCNP et ATA restent en lecture seule. La continuité de ces flux sans modification d’objet est contrôlée par les listes, les réponses, les durées, les versions opaques et les segments finaux.

| Scénario | Intervention limitée au diagnostic | Critère contrôlé |
|---|---|---|
| fin | Le crochet du flux NetworkPolicy attend le signal juste après le retour de l’écriture durable. | Le segment suivant commence après le signal et couvre la borne d’arrêt. |
| persistance | Le crochet suspend ce même flux après le vidage du tampon Python et avant le véritable appel à fsync. | Le signal précède le retour durable et un segment final supplémentaire est conservé. |
| rupture | Fermeture de notre seule connexion de lecture NetworkPolicy après réception d’une réponse HTTP 200 du proxy. | Le flux interrompu doit conserver une erreur non nulle et être rejeté par le rejeu natif. Les sept autres doivent encore se terminer correctement. |

Les deux scénarios positifs utilisent la fonction `resource_watch` du lot. Les crochets ne modifient pas les segments. Le troisième scénario agit seulement sur le socket de son propre client. Une fermeture anticipée, une erreur de contrôle ou une sortie incomplète interdisent la production d’un résultat validé. La suppression du namespace reste tentée dans le bloc de sortie après contrôle de propriété. En cas d’interruption brutale, conserver les originaux et rapprocher l’UID de `namespace.json` de l’état réel avant toute intervention.

## Vérification hors ligne

```sh
"$PYTHON" -I -B publier.py --prive "$CONTINUATION/tmp/watch25-d01" SORTIE_NEUVE
"$PYTHON" -I -B publier.py --public SORTIE_NEUVE/observations.json AUTRE_SORTIE_NEUVE
"$PYTHON" -I -B test_publier.py
```

Le premier passage vérifie les empreintes des fichiers bruts, la liaison entre objets, les réponses HTTP et le cycle de la politique. Il remplace les UID et les versions de ressource par des alias stables pour ce diagnostic. Les temps UTC sont translatés d’une même constante. Les durées monotones restent entières en nanosecondes. La synthèse contient les empreintes de l’instrument, du protocole et du manifeste privé.

Le second passage recalcule indépendamment les bornes, le chaînage des versions, les changements d’objets et les effectifs HTTP à partir de la projection. Les preuves de propriété brutes et les réponses originales nécessitent l’archive privée. Les deux sorties doivent être identiques. Les 11 altérations de contrôle de `resume.json` sont appliquées sur des copies en mémoire. Le test d’erreur 410 est artificiel. La coupure du troisième scénario est distincte.

- `flux.csv` donne la marge de fin par rapport à la borne d’arrêt et le début du dernier segment par rapport au signal. Les deux champs sont laissés vides pour le flux interrompu.
- `signaux.csv` donne le délai entre la fin du segment précédent et le signal. Le délai signé signal moins retour durable doit être positif ou nul pour `fin` et négatif ou nul pour `persistance`.
- `http.csv` conserve l’ordre et les bornes des requêtes. Les succès après signal sont inclus dans la période suivant le retrait de la politique.
- `observations.json` permet le rejeu autonome. `resume.json` sépare les flux positifs, le rejet imposé et les sept flux préservés.
