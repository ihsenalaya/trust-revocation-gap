# Identité des images et contrôles de refus

L’image locale `kindest/node:v1.35.0` pour Linux amd64 expose la même empreinte dans son identifiant Docker `.Id`, dans la référence `kindest/node` de `.RepoDigests` et dans la constante `NODE_SHA` des deux versions examinées.

```text
sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661
```

Cette égalité a été mesurée sur le moteur local. Les champs ont des usages différents et leur égalité ne se généralise pas à tous les moteurs ou formats d’image. La vérification préalable de `create.capacity` teste le digest de dépôt. Les contrôles suivants comparent le champ `.Image` du conteneur à l’identifiant d’image attendu. Aucun changement de contrôle n’était nécessaire.

| Contrôle | Cas testé en simulation | Résultat |
|---|---|---|
| `tools/create.py`, fonction `create` | Image différente sur le nœud de contrôle ou sur l’un des deux workers | Refus avant écriture des identités |
| `src/lab.py`, fonction `identity` | Identifiant du conteneur conforme, image différente | Refus sur chacun des trois rôles testés |
| `tools/images.py`, fonction `node` | Worker reconnu, image différente | Refus avant tout préchargement |

Les huit tests couvrent les images conformes et étrangères aux trois contrôles et au contrôle préalable du digest. Ils exécutent les fonctions de référence avec les appels externes simulés. Le script compare également les expressions des trois contrôles entre la référence gelée et la copie de travail. Les empreintes des fichiers de référence concordent avec le protocole gelé.

Le vérificateur OCI de référence a relu en mémoire l’archive et le BusyBox locaux. L’index, le manifeste Linux amd64, la configuration, la couche et son empreinte décompressée concordent. Les 80 manifestes et 80 configurations distinctes correspondent à l’inventaire de travail dans le même ordre. Les 80 anciennes correspondances de registre et les 80 liaisons CRI sur chacun des deux workers historiques sont reproduites sur fichiers.

Les seules opérations Docker réelles sont les lectures locales `image inspect` et `image save`. Aucun registre, conteneur actif ou cluster n’a été consulté. Le préchargement et l’identité des futurs nœuds restent à vérifier lors d’une exécution autorisée. Les empreintes, le périmètre et les résultats figurent dans [le reçu de contrôle](images.json).

En environnement privé, depuis la racine de la reprise, utiliser Python 3.12 et les dépendances de la référence accessibles dans `PYTHONPATH`.

```sh
python -B -m unittest discover -s tests -p test_foreign_image.py -v
python -B tools/check_images.py
```

Le contrôle utilise un répertoire temporaire privé sous `tmp/`. Si le reçu existe déjà, il est comparé en mémoire et conservé tel quel.
