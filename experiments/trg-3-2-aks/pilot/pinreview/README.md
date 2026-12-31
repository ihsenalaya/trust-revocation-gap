# Épingles de C04, C05, C06 et C08

**Le retrait des objets noyau n’est pas certifié.** Cet audit local ne constate aucun état actuel des nœuds. Les sources du pilote, les journaux antérieurs et les objets du laboratoire restent intacts.

## Ce que signifie l’arrêt du retrait

Le [générateur natif](../direct/progfix.py) affecte le nom d’étape `retire.cgroup_not_empty` **avant** l’appel `cg.ReadDir(-1)`. Si cet appel renvoie une erreur, le code la propage. Une liste effectivement lue et non vide provoquerait le refus interne sans errno. Le code 2 correspond à ENOENT lors de cette lecture, sur un descripteur déjà ouvert et examiné par `Fstat`. Il ne dit pas si le cgroup a été détruit. Le chemin n'a pas atteint l'examen de `cgroup.events`, des liens ou du bail. La trace seule ne donne pas le nombre de liens de l'inode.

| Pilote | Inventaire attendu | Limite de preuve |
|---|---|---|
| C04 | Deux cartes et deux liens, sans marqueur | L'échec historique est `retire.dead errno=0`. La comparaison par programme épinglé est impossible avec cet inventaire. Le refus initial `sync.acquire errno=1` ne distingue pas les appels qui peuvent le produire. |
| C05 | Deux cartes, deux programmes, deux liens et un marqueur | L'[inspection](../direct/inspect05/README.md) rapporte ENOENT. Les six noms ne prouvent ni l'identité ni le détachement des programmes. |
| C06 et C08 | Même modèle que C05, un répertoire par UID | Les vérifications de [métadonnées](../resume08/README.md) ne lisent pas le contenu des liens ou des cartes. Les effectifs attendus ne constituent pas une observation actuelle. |

Le [reçu antérieur à C06](../direct/inspect_pair/observation.json) constate quatre et six entrées lors de deux passages. Il ne couvre ni C06 ni C08. Pour les quatre tentatives, les 22 entrées et les trois marqueurs constituent le **schéma attendu** si tous ont été conservés.

## Conditions manquantes

Le [retrait d'origine](../retire.sh) exige le Pod de maintenance déjà en place, le même UID, le même nœud, son démarrage et le montage en lecture seule du cgroup cible. Après retrait de ce Pod, recréer un répertoire de même nom ou monter un autre cgroup ne restitue pas le descripteur ni l'inode d'origine. Le chemin C04 ne peut pas être traité par la logique à six épingles. Aucun élargissement de privilèges n'est proposé.

Pour C05 et les variantes suivantes, conserver toutes les conditions de vacance, d'archivage, de verrouillage et d'identité du pilote. Un contrôle utile doit aussi établir les faits suivants.

- Le montage est du type attendu et son inode initial égale `lease.Parent`. La lecture de `cgroup.events` échoue avec l’erreur attendue. Une erreur de liste n'est jamais assimilée à une liste vide.
- Le bail correspond au Pod, au démarrage, à l'image et au périmètre, sans autorisation active ou en attente. Le marqueur est unique, régulier et de contenu exact.
- Les six entrées correspondent aux deux programmes et aux deux cartes attendus. Les deux liens ont le sens voulu et l'identifiant de cgroup détaché attendu par le contrat. Les identifiants de programmes non nuls égalent ceux des liens. Les types, tags et identifiants des cartes concordent.
- La relecture porte sur les mêmes objets. Une preuve portant sur les descripteurs ouverts ne garantit pas la stabilité ultérieure des chemins. Le verrou des portes ne protège pas contre un écrivain externe qui ignorerait ce verrou. L'effacement natif est séquentiel. Une interruption après la première suppression laisserait une opération partielle.

Aucun échec de ces contrôles n’autorise un retrait. En l’absence du montage d’origine, conserver le constat de rétention et les preuves. Une future opération de maintenance demanderait un contrat séparé établissant la provenance des objets, la preuve de détachement, l'exclusivité sur les chemins et la reprise d'un effacement partiel.

## Diagnostic hors ligne

`review.py` construit en mémoire une variante de la méthode de retrait issue de l'assemblage C08. L'empreinte du manifeste des 19 sources et dépendances directes est exigée avant toute transformation. Le diagnostic supprime entièrement la portion d'effacement de cette méthode. Une erreur ENOENT sans entrée, sous deux liens et explicitement rattachée à `readdirent`, permet de poursuivre uniquement le diagnostic, en conservant l'erreur. Toute autre erreur ou lecture partielle est refusée. Les vérifications natives des épingles et de la porte subsistent. Après une seconde vérification de l'inode, du bail et des deux liens, même le cas favorable termine sur une erreur. Il n'existe aucun reçu de retrait réussi dans cette variante.

Utiliser le répertoire Go privé déjà assemblé pour [Renewal2](../renewal2/README.md). Dans la copie locale de travail il s'agit de `../renewal2/.local/check3/agent32`. Ce répertoire privé ne fait pas partie des résultats. Les tests nécessitent Linux, Go et des modules déjà en cache.

```sh
python3 -I -B review.py "$AGENT32_ASSEMBLE"
python3 -I -B test.py "$AGENT32_ASSEMBLE"
```

Le test compile dans un dossier éphémère sous ce répertoire sans téléchargement. Il vérifie la classification des erreurs, la borne d'expiration, le refus d'un ancien inode, l'état en attente et l'impossibilité d'obtenir le succès du diagnostic. Ces tests n'ouvrent aucun cgroup ou objet BPF et n'émettent aucune requête API. Ils ne valident pas la sémantique du noyau AKS.
