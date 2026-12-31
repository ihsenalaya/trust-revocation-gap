# TRG 3.2 — temps de fermeture du droit courant sur AKS

[Plan fixé](DESIGN.md) · [Blocs](paired.csv) · [Délais](integrated.csv) · [Totaux](summary.csv) · [Flux](flows.csv) · [Lectures initiales](lookups.csv) · [Preuves](proof/)

**Le retrait de l'ancien droit est plus rapide sur les deux nœuds. Il reste des communications réussies entre la décision et la fermeture.** Sur les deux paires dont les cycles de lecture sont comparables, la fermeture a avancé de 18,12 ms sur A et de 20,22 ms sur B. Depuis le signal initial, les gains observés ne sont que de 6,44 et 2,14 ms. La confirmation finale depuis ce même signal n'a pas accéléré.

## Mesures intégrées sur AKS

Quatre blocs prévus, trois complets et deux utilisables pour les écarts appariés fixés dans le plan. Sur neuf tentatives, sept retraits ont été mesurés et deux démarrages ont échoué avant mesure. Les trois blocs complets sont présentés intégralement, avec leurs deux versions. La quatrième observation parallèle est examinée séparément. Ces mesures n'entrent dans aucune campagne historique.

| Bloc | Décision → fermeture, série puis parallèle | Décision → génération confirmée T2, série puis parallèle | Écart apparié de fermeture | Écart signal → fermeture |
|---|---:|---:|---:|---:|
| A14 | 49,10 → 30,98 ms | 87,28 → 75,73 ms | −18,12 ms | −6,44 ms |
| B14 | 50,24 → 30,01 ms | 91,68 → 75,95 ms | −20,22 ms | −2,14 ms |
| A15 | 53,70 → 26,27 ms | 93,76 → 101,88 ms | non comparable | non comparable |

L'écart médian apparié depuis la décision vaut −19,17 ms sur A14 et B14. Le temps signal → décision a augmenté respectivement de 11,68 et 18,08 ms sur ces deux paires. Entre le signal et T2, les écarts sont de +0,13 et +2,36 ms. Le contrôleur est identique. Les mesures n'établissent pas l'origine de la variation avant la décision. Deux paires excluent une conclusion statistique générale.

**Contre-exemple A15.** La fermeture parallèle a précédé la publication cohérente de toutes les preuves nécessaires au contrôle final. L'agent a dû relire le journal 29,01 ms après la fermeture, sans rétablir l'autorisation. La confirmation T2 est plus tardive qu'en série. Cet essai reste visible dans les distributions et les dénominateurs. Le plan écarte les écarts appariés lorsque les cycles de lecture diffèrent.

## Trafic et délais sur les trois blocs complets

Les temps sont les médianes descriptives des trois observations de chaque colonne. Les fractions comptent les opérations ou départs de la sonde concernée sur toute la fenêtre indiquée. Elles ne constituent pas des répétitions indépendantes.

| Mesure | Série | Parallèle |
|---|---:|---:|
| Décision → fermeture vérifiée | 50,24 ms | 30,01 ms |
| Décision → confirmation finale T2 | 91,68 ms | 75,95 ms |
| Succès, départs primaires après décision, sans marge | 0/180 | 0/180 |
| Succès, départs TCP persistants rapides après décision, sans marge | 18/1 146 | 12/1 142 |
| Succès, départs rapides après décision + 5 ms | 14/1 142 | 8/1 138 |
| Réceptions, départs primaires après fermeture, sans marge | 0/180 | 0/180 |
| Réceptions, départs rapides après fermeture, sans marge | 0/1 128 | 0/1 130 |
| Succès témoins primaires | 336/336 | 336/336 |
| Succès témoins rapides | 1 050/1 050 | 1 050/1 050 |
| Début stable, sonde rapide après fermeture, depuis la décision | 64,86 ms | 42,54 ms |
| Confirmation de cette série rapide | 323,82 ms | 302,54 ms |
| Début stable, sonde primaire après fermeture, depuis la décision | 73,78 ms | 61,04 ms |
| T4 historique, début stable primaire après T2, depuis la décision | 323,83 ms | 310,77 ms |
| Confirmation de T4 historique | 1 504,37 ms | 1 490,86 ms |

La résolution des sondes est déterminante. Le premier départ primaire après la fermeture est parfois antérieur à T2 et ne satisfait donc pas la règle historique de T4. Le seuil de 200 ms est dépassé par le T4 primaire historique sur les six exécutions. Les observations rapides à 20 ms ne remplacent pas ce critère. Aucun départ avant fermeture suivi d'une réception ou réponse après fermeture n'a été observé dans les flux contrôlés des trois blocs.

Les sept exécutions mesurées aboutissent à `REVOKED/applied`. Les preuves TCP satisfont les contrôles du retrait conservatoire. Le verdict global demeure **INCONCLUSIVE** sur les sept. Des rejets sont déjà comptés avant T2, le compteur de SYN rejetés en entrée est nul dans les blocs complets et une NetworkPolicy agit en parallèle. L'attribution exclusive à eBPF est donc indéterminée. Le contrôle indépendant retrouve successivement zéro, deux, puis zéro programme attaché sur le même cgroup vivant dans les sept essais. Les quatorze consultations directes des liens par identifiant ont été refusées par le noyau. Aucun constat de destruction globale des objets ne découle du seul détachement.

## Cas non apparié et incidents de démarrage

B15 est absent de la comparaison. Dans le [bras parallèle de B15](standalone.csv), l'ancien droit était fermé à 31,84 ms. La première lecture groupée du canal n'a pas permis de valider l'ensemble des états. Les trois appels individuels ont répondu. La trace ne permet pas de désigner précisément le champ divergent. Le droit est resté fermé pendant la relecture. Le journal signé initial et le journal accepté à la fin concernent le même retrait. La confirmation finale a pris 107,61 ms au total. Ce cas fait partie des observations et ne contribue à aucun écart apparié.

Les deux démarrages du bras séquentiel B15 ont échoué avant mesure, d'abord sur le témoin puis sur la cible. Une adresse attribuée par le cluster correspondait chaque fois à une des bornes du /24 que la [sonde](../revoke33/probes.py) exclut dans `identity()`. Le témoin a rendu le code 2 et, lors de la reprise, la cible a redémarré sans devenir disponible. Les deux agents de mesure n'ont pas démarré. L'unique reprise technique prévue est consommée. Aucune valeur n'est imputée. Pour une future validation, vérifier le préfixe réel et les adresses réservées de l'interface avant de figer les sondes. La règle de la sonde a été conservée ici.

Les archives techniques et les identifiants réels restent privés. Les fichiers [standalone_scope.csv](standalone_scope.csv) et [standalone/](standalone/) conservent le reçu et la preuve pseudonymisée de l'observation B15. La vérification privée du nettoyage des sept exécutions s'effectue avant la séparation de cette preuve du dossier `proof/`. Au rejeu, [summary.py](summary.py) vérifie séparément cette observation et les trois paires, y compris les identités de nœud pseudonymisées et la correspondance avec le plan. Le [tableau des temps depuis le signal](timeline.csv) ajoute au délai depuis la décision le délai signal → décision de chaque exécution. Cette analyse complémentaire est descriptive.

## Interprétation et reproduction

Le délai de fermeture se termine à la relecture vérifiée de la carte qui retire l'ancien droit. Le temps T2 historique se termine à la confirmation de la nouvelle génération après toutes les vérifications. Le début stable est daté rétrospectivement par le premier départ de la série de cinq refus. Le temps de confirmation est également conservé. Un compteur nul ou une perte de connectivité sans les autres preuves ne suffit pas à attribuer un rejet. Les mesures portent seulement sur le retrait d'un droit actif, sur deux nœuds du même AKS, avec une source contrôlée signée.

La [modification](lookup.go) utilise le dernier nom de ReplicaSet vérifié comme adresse de lecture. Les quatre réponses sont neuves. Le contrôle de filiation rejette les divergences et chaque lecture du premier journal n'est consommée qu'une fois. L'agent n'utilise la lecture anticipée que pour un retrait. Les concessions de droit restent séquentielles et toute reprise exige un nouveau journal. La publication sur la carte reste confiée au même écrivain. Les deux versions effectuent normalement onze lectures Kubernetes de réconciliation par cycle mesuré. La variante en concentre quatre et réalise une vérification de signature supplémentaire. Une notification devenue obsolète peut nécessiter quatre lectures supplémentaires avant de reprendre le parcours séquentiel. Les durées de lecture sont observées côté client. Le coût CPU et le coût côté serveur API ne sont pas établis.

- [Ordre et images par empreinte](order.csv), [sept lectures encadrées](gets.csv), [borne de fermeture](guard_boundaries.csv) et [borne de confirmation](boundaries.csv).
- [Détachement sur cgroup vivant](detachment.csv) et [registre de nettoyage](scope.csv). La requête de programmes avant et après est indépendante de la fermeture des descripteurs. Une réponse EPERM à l'ouverture par identifiant de lien laisse la destruction globale de l'objet indéterminée.
- [Audit privé](audit36.py) des archives, signatures et identités. Après nettoyage par [close.sh](../revoke33/close.sh), utiliser `python3 -IB audit36.py --cleanup RACINE_PRIVEE INVENTAIRE`. Les preuves publiques permettent la vérification arithmétique. L'authentification des originaux nécessite les archives privées.

À partir de ce dossier et des dossiers voisins du même commit, avec fins de ligne LF

```sh
sha256sum --quiet -c SHA256SUMS
sha256sum --quiet -c FROZEN.sha256
python3 -IB test_replay36.py
python3 -IB summary.py
```

La synthèse vérifie les tables de mesure avec [replay36.py](replay36.py) et rapproche les empreintes des reçus privés exportés. Elle ne régénère pas les reçus de nettoyage. La [construction](build.sh) reprend les entrées de [revoke35](../revoke35/README.md) dans une copie neuve avec `CLANG=clang-15 bash build.sh "$SORTIE2/agent/agent32" "$SORTIE36"`. Go 1.27.5 et Clang 15.0.7. Agent compilé `a092974cd9cffda61ff6dc9fea7df65efc3b22520797550bbcc73a7d411a473c`. Exécutable du pilote `ef921830ccb01cf9bc606285dfa046b459ac621d8639db89f1cfc67a19abe9ac`. Le pilote utilise la même sélection et les mêmes vérifications, sur des liens temporaires. La variante à liens épinglés n'est pas chronométrée. Le [lanceur intégré](../revoke33/run.sh) utilise les paramètres du plan.
