# Rejeu de la livraison

## Copie de contrôle

Depuis le dossier contenant le ZIP et son empreinte, sous Linux avec Python 3.12.16 et les utilitaires GNU, choisir un dossier neuf. Le rejeu public emploie la bibliothèque standard.

```bash
set -euo pipefail
sha256sum --check controle-trg-kind-d6.zip.sha256
dest=$(mktemp -d)
python3 -B -m zipfile -e controle-trg-kind-d6.zip "$dest"
cd "$dest"
sha256sum --quiet -c SHA256SUMS
python3 -I -B analyse/tests_publics.py
sha256sum --quiet -c SHA256SUMS
rc=0
python3 -I -B verify.py || rc=$?
printf 'Code de couverture %s\n' "$rc"
exit "$rc"
```

Dans la copie Git, partir du répertoire `lecture` pour les deux derniers contrôles. Le code attendu pour ce lot est **2**. Le code 0 exige la complétude, le code 3 indique une incohérence. Le vérificateur refait les trois filtres, les contrôles de filiation, l’intégrité des références de preuve, la déduplication et la correspondance des tentatives. Il régénère les tableaux des cinq séries, les analyses de sensibilité, le rapprochement des registres, les figures du diagnostic et de chaque préqualification ainsi que les trois figures des autres séries, le rapport et l’état dans un répertoire temporaire. Il compare les empreintes des fichiers obtenus. Le rejeu historique contrôle les dates, les appariements et l’effet du filtre de mai 2022.

Le rapport `checks/complete.json` provient de la revue privée. Les preuves individuelles brutes, les identifiants d’accès, les binaires, les couches OCI et les clés n’accompagnent pas cette copie. L’index `export/proofs.csv` donne des empreintes et des tailles. Un lecteur public peut vérifier les calculs sur les observations exportées. Une nouvelle authentification des signatures, des observations et des ressources exige l’archive privée. Les exemples privés ci-dessous supposent cette archive.

## Tests et comparaison à la référence

Depuis la racine extraite, sur une copie accessible en écriture pour les tests temporaires, exécuter les contrôles ci-dessous. Les 279 tests publics comprennent 34 tests du [rejeu P2](analyse/p2/REJEU.md) et 19 tests du diagnostic d’attribution. Les cinq tests privés de liaison CRI de la série P1/P4 demandent les dépendances instrumentales et leur module de diagnostic. Ils ont leur propre exécution dans le lab.

```bash
set -euo pipefail
python3 -I -B analyse/tests_publics.py
sha256sum --quiet -c SHA256SUMS
```

La comparaison directe est facultative pour le rejeu courant. Définir REF comme le chemin absolu de la copie intacte de lecture du commit `34f4612514f94c719c802485ce6d4d641a3187fc`. Elle contient les deux compteurs historiques erronés.

```bash
set -euo pipefail
(cd "$REF" && sha256sum --quiet -c SHA256SUMS)
python3 -I -B analyse/p14/comparer.py "$REF" synthese/p14 export | cmp - checks/correction-p14.json
```


## Admission et pilote 01

La session s02 est close. La préqualification a réussi. Le pilote 01 est défavorable avec une attribution indéterminée. Le pilote 04 ne peut pas démarrer sous le [contrat gelé](checks/CONTRATS.md). La recette ci-dessous est limitée à la revue. Ne pas rappeler le lanceur de collecte. Le [diagnostic](synthese/p2-attribution/diagnostic.md) et le [journal des sessions](checks/journal.json) explicitent le résultat conservé.

## Rejeu privé sous verrou après arrêt

```bash
set -euo pipefail
umask 077
B="$HOME/trg-azure/docker-20261229t1145z-3989f96"
A="$HOME/trg-azure/reprise-20261228t1721z-5862ed5"
cd "$B/v2.3/trg-kind-20261228t1329z-3b4e2d1"
export TRG_FILTER="$PWD/tools/filter_23.py" TRG_LANE=p2
export TRG_OUT="$(mktemp -d "$B/prive/rejeu-XXXXXXXX")/stop"
bash "$A/tools/locked.sh"
```

Archiver le code et comparer les filtres et les journaux. Le code 2 marque une couverture partielle. Recalculer les ajouts depuis une sauvegarde vérifiée et produire une nouvelle livraison distincte. La fermeture de P2 exige en plus un contrôle de propriété sous verrou, la couverture et la sauvegarde complète, puis les reçus de retrait. Aucune commande de fermeture n’est lancée par cette recette.
