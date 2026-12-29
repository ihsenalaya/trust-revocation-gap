# Rejeu de la livraison

## Copie de contrôle

Depuis le dossier contenant le ZIP et son empreinte, sous Linux avec Python 3.12.16 et les utilitaires GNU, choisir un dossier neuf. Le rejeu public emploie la bibliothèque standard.

```bash
set -euo pipefail
sha256sum --check controle-trg-kind-stabilisation.zip.sha256
dest=$(mktemp -d)
python3 -B -m zipfile -e controle-trg-kind-stabilisation.zip "$dest"
cd "$dest"
sha256sum --quiet -c SHA256SUMS
rc=0
python3 -I -B verify.py || rc=$?
printf 'Code de couverture %s\n' "$rc"
exit "$rc"
```

Dans la copie Git, partir du répertoire `lecture` pour les deux derniers contrôles. Le code attendu pour ce lot est **2**. Le code 0 exige la complétude, le code 3 indique une incohérence. Le vérificateur refait les trois filtres, les contrôles de filiation, l’intégrité des références de preuve, la déduplication et la correspondance des tentatives. Il régénère les tableaux des cinq séries, les analyses de sensibilité, le rapprochement des registres, les figures du diagnostic et de chaque préqualification ainsi que les trois figures des autres séries, le rapport et l’état dans un répertoire temporaire. Il compare les empreintes des fichiers obtenus. Le rejeu historique contrôle les dates, les appariements et l’effet du filtre de mai 2022.

Le rapport `checks/complete.json` provient de la revue privée. Les preuves individuelles brutes, les identifiants d’accès, les binaires, les couches OCI et les clés n’accompagnent pas cette copie. L’index `export/proofs.csv` donne des empreintes et des tailles. Un lecteur public peut vérifier les calculs sur les observations exportées. Une nouvelle authentification des signatures, des observations et des ressources exige l’archive privée. Les exemples privés ci-dessous supposent cette archive.

## Tests et comparaison à la référence

Depuis la racine extraite, sur une copie accessible en écriture pour les tests temporaires, exécuter les contrôles ci-dessous. Les 177 tests publics comprennent 25 tests du [rejeu P2](analyse/p2/REJEU.md). Les cinq tests privés de liaison CRI de la série P1/P4 demandent les dépendances instrumentales et leur module de diagnostic. Ils ont leur propre exécution dans le lab.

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

## Reprise privée de P2

Vérifier le [diagnostic de l’horloge](synthese/diagnostic/DIAGNOSTIC.md), le [registre des préqualifications](synthese/prequalification/sessions.csv) et l’[état du plan](STATUS.md). Le code de la commande complète et l’admission par l’horloge sont deux informations indépendantes. Le refus historique au code 75 a précédé toute collecte. Une boucle de relance sélectionnerait une fenêtre favorable.

Avant tout nouvel appel, exiger un diagnostic ou une intervention documentée, la stabilité de la synchronisation, le contrôle des UID, des versions et des sauvegardes sur la cible existante, la vérification des empreintes et du journal sous verrou et l’absence de tentative ouverte. Conserver le seuil de 5 ms de la préqualification et celui de chaque essai. Ne pas lancer si la cible est fermée ou le plan épuisé. Les commandes de consultation qui activent un service via D-Bus peuvent perturber le diagnostic. Utiliser `systemctl show systemd-timesyncd -p ActiveState -p UnitFileState` pour contrôler son état.

Les 196 unités kindnet et les 39 contrôles sont clos. Ne recréer aucun cluster. La préqualification indépendante observe le même seuil de 5 ms pendant 120 s. Elle s’ajoute à celui du pilote. Un code 75 de cette sonde impose une nouvelle analyse de l’horloge. Une erreur d’identité interdit la collecte. La commande suivante démarre la collecte uniquement si la préqualification est conforme et si la cible de campagne existe toujours.

```bash
set -euo pipefail
umask 077
A="$HOME/trg-azure/reprise-20261228t1721z-5862ed5"
cd "$A/v2.2/trg-kind-20261228t1329z-3b4e2d1"
bash "$A/live-analysis/requalifier-p2.sh"
```

Le script exécute `bash tools/resume.sh p2 collect` après vérification. Il n’applique aucun réglage système. Ne jamais le lancer en concurrence avec une session existante. Vérifier les reçus de tranche et le dernier état réel. Sur cible existante, la vérification de propriété remplace le contrôle de vacance réservé aux créations.

## Validation privée après arrêt

Depuis la même racine et avec `A` défini, choisir une destination hors des archives. Le sous-shell conserve le code de couverture de la voie. Il n’exécute aucune fermeture.

```bash
(
  set -euo pipefail
  umask 077
  export TRG_FILTER="$PWD/tools/filter_22.py" TRG_LANE=p2
  work=$(mktemp -d "$A/private/controle-XXXXXXXX")
  export TRG_OUT="$work/stop"
  rc=0
  bash "$A/tools/locked.sh" || rc=$?
  case "$rc" in 0|2) ;; *) exit "$rc" ;; esac
  export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
  export PYTHONPATH="$PWD/runtime/deps"
  python3 -B "$A/live-analysis/cumulative22.py" "$PWD" "$TRG_OUT" "$work/export"
  python3 -B "$A/live-analysis/context22.py" "$PWD" "$work/export"
  for p in p14 p3 p5; do
    python3 -B "$A/live-analysis/$p/export22.py" "$PWD" "$work/export/$p"
  done
  printf 'Contrôles privés dans %s\n' "$work"
  exit "$rc"
)
```

Ces étapes dépendent des racines sœurs privées 2.0 et 2.1, du préfixe de journal scellé, de l’environnement runtime et des matrices initiales. L’amendement 2.2 exige la chaîne entière. Conserver les rapports précédents. Une clôture globale requiert les reçus de toutes les preuves, le rejeu privé complet, les filtres à 0, l’identité et le journal revalidés sous verrou, la capacité et la sauvegarde vérifiées et le reçu de retrait.
