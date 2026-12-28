# Contrôler le lot et reprendre dans l’environnement privé

## ZIP de contrôle hors ligne

Le ZIP contient les rapports sous verrou, les empreintes des preuves, les données dérivées, les contrôles historiques, les plans, le diff et des sources de vérification. Il permet de contrôler le bilan sans Docker. Les traces originales, les journaux privés, les exécutables et les identifiants du lab restent hors du ZIP. Ne pas s’en servir comme racine de collecte.

Depuis le répertoire du ZIP, dans un shell Linux avec Python 3.12, exécuter dans un dossier de destination neuf.

```bash
(
  set -euo pipefail
  sha256sum --check controle-trg-5862ed5.zip.sha256
  d=$(mktemp -d)
  python3 -m zipfile -e controle-trg-5862ed5.zip "$d"
  cd "$d"
  sha256sum --quiet -c SHA256SUMS
  rc=0
  python3 -I -B verify.py || rc=$?
  printf 'Code du contrôle %s\n' "$rc"
  exit "$rc"
)
```

Le résultat attendu pour cette livraison est **2** avec empreintes conformes et couverture partielle. Le code 3 indique une incohérence. Le vérificateur de cet instantané exige les effectifs observés. Il ne valide aucune collecte ultérieure. Le contrôle d’exhaustivité compare tous les fichiers du dossier, donc ne pas y écrire de journaux. Le manifeste contrôle les octets. L’empreinte indépendante donnée avec le ZIP permet de vérifier le conteneur.

Le filtre fourni est `tools/controle_TRG_5862ed5.py`. Celui de l’avenant compare deux empreintes 2.1, vérifie la filiation et l’ordre des trois plans, puis appelle la logique du filtre de référence. Exemple après extraction à la racine du ZIP.

```bash
w=v2.1/trg-kind-20261228t1329z-3b4e2d1
python3 -B tools/controle_TRG_5862ed5.py kindnet --protocol "$w/plans/protocol-2.0.yaml" --report checks/2.0-kindnet/complete.json
python3 -B "$w/tools/filter_21.py" all --protocol "$w/protocol.yaml" --report checks/2.1-p2/complete.json
```

## Contrôle avec les preuves privées sous Ubuntu WSL2

Conserver côte à côte la livraison privée 2.0 en lecture seule et la reprise 2.1. Les chemins relatifs sont intentionnels. La copie légère lit les deux exécutables, les dépendances et la référence dans 2.0. Elle conserve sa propre archive OCI vérifiée. Le ZIP n’inclut pas les trois fichiers d’origine avec adresses de test ou de collecte `test_p2.py`, `test_p2_live.py` et `observe.py`. Ils restent inchangés dans l’environnement privé.

```bash
set -euo pipefail
umask 077
export R="$HOME/trg-azure/trg-kind-20261228t1329z-3b4e2d1"
export A="$HOME/trg-azure/reprise-20261228t1721z-5862ed5"
export W="$A/v2.1/$(basename "$R")"
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export PYTHONPATH="$R/runtime/deps" PYTHONDONTWRITEBYTECODE=1
export TMPDIR="$R/tmp"
(cd "$R" && sha256sum --quiet -c SHA256SUMS)
(cd "$R/baseline" && sha256sum --quiet -c SHA256SUMS && python3 -B -m unittest discover -s tests -v && python3 -B tools/replay.py --check derivedLocal)
(cd "$A" && python3 -B tools/fresh_baseline.py)
(cd "$R" && python3 -B tools/reproduce.py)
(cd "$W/continuation" && python3 -B -c 'from src import lab; lab.verify_inputs()' && python3 -B -m unittest discover -s tests -v)
(cd "$A" && python3 -B -m unittest discover -s tests -v)
```

Le contrôle externe de non-fermeture à vide porte sur l’état avant tout premier essai. Après la première collecte, conserver son reçu et appliquer le contrôle frais suivant. Les tests utilisant des données de substitution restent hors des dénominateurs. `tools/export_control.py` fige ce bilan sans capture récente. Il refuse un nouveau registre. Pour la suite, conserver cette livraison et créer un nouvel export à partir des rapports frais et des journaux rejoués.

## Départ sur une cible vacante

Dans Ubuntu WSL2, une fois la capacité obtenue, sur une cible toujours absente et après vérification de l’absence de collecte ou de suite 2.0 plus récente, exécuter le bloc suivant. La création des trois nœuds est conditionnelle à la réussite du contrôle.

```bash
cd "$HOME/trg-azure/reprise-20261228t1721z-5862ed5/v2.1/trg-kind-20261228t1329z-3b4e2d1" &&
bash tools/resume.sh kindnet check &&
bash tools/resume.sh kindnet collect
```

La première tranche commence par les qualifications. Les premières vagues principales prévues sont `p3-05-40-8` puis `p3-05-20-8`. Ne pas cibler les unités une à une. Les commandes de `export/gaps.csv` désignent la même reprise de voie et ne doivent pas être exécutées en boucle.

Lire le dernier reçu `continuation/logs/session-*.jsonl`, le journal des tentatives et l’état des identités après chaque arrêt. Un code 75 exige de distinguer capacité, pause et fin de tranche. Une cible existante échoue normalement au test de vacance. Vérifier propriétaire, identité, UID, nœuds, contexte, CNI et état du provisionnement. Une création partielle exige un diagnostic. Pour une tranche achevée et une cible reconnue, relancer uniquement `bash tools/resume.sh kindnet collect`. Réserver `recover` à une interruption documentée sur cette cible. Ne pas effacer de verrou, de journal, de fichier de pause ou de preuve d’identité.

## Vérification après arrêt de la collecte

Depuis la racine privée 2.1, choisir `kindnet` ou `p2` dans `TRG_LANE`. Ce bloc ne ferme aucune cible.

```bash
(
  set -euo pipefail
  export TRG_FILTER="$PWD/tools/filter_21.py"
  export TRG_LANE=kindnet
  export TRG_OUT="$(dirname "$(dirname "$PWD")")/checks/review-$TRG_LANE-$(date -u +%s)"
  bash ../../tools/locked.sh
)
```

Le script exécute la revue, prend les verrous, compare le journal avant et après, produit un rapport frais, applique le filtre de voie et le filtre global. La revue seule accepte le vide. Le code global 2 est attendu s’il reste P2. Un rapport obsolète, une tentative ouverte ou un filtre de voie différent de 0 interdit la clôture ordinaire.

**Décision manuelle uniquement.** Exiger sur kindnet 196 résultats supplémentaires, 39 contrôles, 14 qualifications, aucune paire incomplète et toutes les preuves rejouées. Revérifier sous verrou l’empreinte du registre, la propriété et la capacité de sauvegarde. La commande manuelle `bash tools/resume.sh kindnet close` vérifie à nouveau la couverture, crée ou vérifie la sauvegarde et ne retire que la cible reconnue. Examiner le reçu et la disparition effective avant de poursuivre.

Après retrait vérifié de kindnet, mesurer à nouveau C et le volume de résultats. Quand les 12 288 Mio sont disponibles, utiliser `bash tools/resume.sh p2 check && bash tools/resume.sh p2 collect`. Garder 8 192 Mio après la création et avant l’installation. Vérifier les agents, les événements Hubble et les deux pilotes. Refaire le contrôle sous verrou avec `TRG_LANE=p2`. Les 40 unités et les deux pilotes attribués, les contrôles globaux à 0 et les preuves vérifiées sont indispensables avant la décision manuelle `bash tools/resume.sh p2 close`. Conserver les deux reçus de sauvegarde et de retrait. Aucun résultat de clôture n’est anticipé dans ce lot.
