# TRG 3.2 — temps de relecture d'un retrait signé sur AKS

[Plan](DESIGN.md) · [Exécutions](integrated.csv) · [Écarts appariés](paired.csv) · [Lectures](gets.csv) · [Réceptions TCP](boundaries.csv) · [Détachement](detachment.csv) · [Nettoyage](scope.csv)

Dans la première paire terminée sur A, la relecture passe de 81,62 à 71,07 ms et l'activation vérifiée de 108,81 à 97,53 ms. Quatre requêtes principales sur 60 aboutissent après décision dans chacun des deux bras. Aucune réception pour les 56 tentatives primaires par bras émises après activation et marge de 5 ms. L'accélération de la lecture ne suffit donc pas à éliminer l'exposition sur cette paire. La NetworkPolicy est active. L'absence de SYN entrant rejeté par le programme eBPF laisse son attribution exclusive indéterminée.

Sur B, la première paire donne 83,82 puis 59,77 ms de relecture et 117,57 puis 84,91 ms pour l'activation, avec 4/60 succès après décision dans chacun des deux bras. Les deux autres paires prévues seront rapportées après vérification.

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
