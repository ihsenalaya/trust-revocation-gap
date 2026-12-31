# TRG 3.2 — temps de relecture d'un retrait signé sur AKS

[Plan](DESIGN.md) · [Exécutions](integrated.csv) · [Écarts appariés](paired.csv) · [Lectures](gets.csv) · [Réceptions TCP](boundaries.csv) · [Détachement](detachment.csv) · [Nettoyage](scope.csv)

Les quatre paires intégrées sont complètes. Le correctif accélère la relecture et la mise à jour de la carte dans trois paires sur quatre. Les quatre flux primaires ciblés réussissent encore chacun leur première requête après décision dans les huit essais.

| Mesure en ms | Série, médiane de 4 | Parallèle, médiane de 4 | Médiane des 4 écarts appariés |
|---|---:|---:|---:|
| Cycle jusqu'à réception du second journal | 82,72 | 69,39 | −17,30 |
| Intervalle externe des 7 lectures | 58,64 | 42,81 | −13,43 |
| Décision à activation vérifiée | 113,19 | 92,70 | −21,97 |
| Début stable, sonde primaire | 327,98 | 318,25 | −6,48 |
| Confirmation primaire | 1 508,32 | 1 498,48 | −6,66 |
| Début stable, sonde auxiliaire | 127,80 | 103,18 | −24,62 |
| Confirmation auxiliaire | 387,82 | 363,17 | −24,65 |

**Contre-exemple B12.** L'activation se produit à 138,24 ms en parallèle contre 100,58 ms en série. Les sept lectures encadrées raccourcissent de 56,41 à 52,09 ms, mais l'intervalle de sélection et filiation avant ce groupe passe de 22,46 à 50,99 ms. Les intervalles avant le début de la relecture et après la réception du journal augmentent aussi. Les traces ne permettent pas d'identifier une cause unique sur le serveur. Les trois autres écarts d'activation sont −11,27, −32,66 et −55,40 ms. Les sept lectures horodatées sont présentes dans chacun des huit cycles. Le maximum simultané est de trois dans les quatre retraits modifiés et de un dans la référence.

| Trafic | Série | Parallèle |
|---|---:|---:|
| Réponses principales réussies après décision | 16/240 | 16/240 |
| Réponses auxiliaires réussies après décision | 48/1 526 | 40/1 522 |
| Réceptions principales après activation | 0/224 | 0/224 |
| Réceptions auxiliaires après activation | 0/1 478 | 0/1 482 |
| Réponses des témoins principaux | 448/448 | 448/448 |
| Réponses des témoins auxiliaires | 1 400/1 400 | 1 400/1 400 |

Les départs sont comptés après la borne indiquée plus 5 ms. Les écarts de dénominateurs proviennent des créneaux par rapport aux instants observés. Les sessions auxiliaires persistantes et les quatre flux primaires ne sont pas interchangeables. Le démarrage stable observé dépasse 200 ms pour la sonde primaire dans les huit bras. Le journal signé, le retour REVOKED/applied, la relecture des cartes et les sondes TCP sont vérifiés. Les huit verdicts d'attribution exclusive restent INCONCLUSIVE. La NetworkPolicy est active et aucun SYN entrant rejeté n'est corroboré au crochet eBPF. Ces essais ne montrent aucune supériorité générale de la nouvelle version. L'exposition initiale justifie de mesurer à part une fermeture conservatoire.

**Nettoyage.** 8/8 cgroups vivants observés avec deux programmes, puis trois lectures vides chacun. Les 16 recherches de liens par identifiant retournent EPERM. La destruction globale de ces objets reste non certifiée. Les 184 objets temporaires inventoriés ont été retirés. Les 48 Pods ont des identités distinctes.

## Reproduction

Le [module de lecture](parallel.go) est inclus dans la construction de l'agent et dans l'exécutable du pilote. [project34.py](project34.py) vérifie les empreintes exactes du module de départ puis applique les changements dans la copie de construction. Le premier journal authentifié doit indiquer REVOKED. Les décisions positives conservent le lecteur séquentiel. Les lectures simultanées ont des traces distinctes et un échec interrompt le groupe. La décision et l'ancre sont relues après la fin des trois premières lectures. L'agent contrôle de nouveau le journal, le Pod, le conteneur et le cgroup avant validation. La lecture des objets ne vaut pas autorisation.

Depuis ce dossier, avec les dossiers voisins revoke32 et revoke33.

```sh
sha256sum --quiet -c SHA256SUMS
sha256sum --quiet -c FROZEN.sha256
python3 -IB replay34.py
python3 -IB test_replay34.py
```

Pour reconstruire la variante, reprendre les entrées de [revoke33](../revoke33/README.md) et lancer `CLANG=clang-15 bash build.sh "$SORTIE2/agent/agent32" "$SORTIE34"`. Go 1.27.5, Clang 15.0.7. Agent compilé `5f25484db92bc31af1968c5ac325835635a926c8ec8f476aa72a2de1706de67f`, exécutable de mesure `4b2cd5f6b2fd5e6c3bff79a94035164ba6593fec5f4b5bb3e0bef586b685d5f0`. L'ELF et la sonde sont identiques à ceux de la référence.

Les deux bras utilisent le [lanceur intégré](../revoke33/run.sh) avec les identifiants, les images de l'[ordre fixé](order.csv) et les paramètres du plan. L'[audit privé](audit34.py) sélectionne le digest attendu par position, réutilise le vérificateur de signatures et compare les calculs privés et publics. Après archivage et nettoyage contrôlé par UID avec [close.sh](../revoke33/close.sh), utiliser `python3 -IB audit34.py --cleanup RACINE_PRIVEE INVENTAIRE`. Les archives brutes et les identifiants restent privés. Les signatures originales ne sont pas revérifiables depuis les seules [preuves pseudonymisées](proof/). Le banc exerce la chaîne de retrait à partir d'une source signée contrôlée. Il ne teste pas le démarrage avant admission ni la reprise après panne.
