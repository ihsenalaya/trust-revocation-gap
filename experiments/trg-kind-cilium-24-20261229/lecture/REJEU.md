# Rejouer le lot hors ligne

Utiliser Linux, Python 3.12.16, les outils GNU `sha256sum` et `patch`. La bibliothèque standard suffit pour la lecture publique. Aucun accès au cluster ni à un registre n'est requis. L'archive contient directement la racine de lecture.

Depuis le répertoire contenant le ZIP et le fichier de contrôle, extraire dans un répertoire neuf.

```bash
set -euo pipefail
umask 077
sha256sum -c controle-trg-kind-cilium-24.zip.sha256
d=$(mktemp -d)
python3 -I -B -m zipfile -e controle-trg-kind-cilium-24.zip "$d"
cd "$d"
sha256sum --quiet -c SHA256SUMS
python3 -I -B analyse/tests_publics.py
rc=0
python3 -I -B verify.py || rc=$?
printf 'Code de couverture %s\n' "$rc"
test "$rc" = 2
sha256sum --quiet -c SHA256SUMS
```

Le contrôle de couverture renvoie 2 pour ce lot partiel. Un code 3 indique une divergence et impose l'arrêt. Un code 0 exigerait la totalité des acquisitions, les contrôles et les preuves de clôture. L’assertion du bloc sur 2 vérifie la reproductibilité du constat partiel. Elle ne modifie pas le code de `verify.py`.

## Recalcul ciblé

Depuis la racine extraite, les commandes suivantes écrivent exclusivement dans un autre répertoire neuf.

```bash
set -euo pipefail
r=$(mktemp -d)
python3 -I -B historique/schema23.py --public historique/mesures/observations.json "$r/historique"
diff -qr historique/mesures "$r/historique"
python3 -I -B analyse/flux/replay.py export/instrument/observations "$r/controle" --instrument
diff -qr export/instrument/synthese "$r/controle"
python3 -I -B analyse/flux/replay.py export/acquisition/observations "$r/pilote"
diff -qr export/acquisition/synthese "$r/pilote"
python3 -I -B analyse/veilles.py "$r/veilles.csv"
cmp bilan/veilles.csv "$r/veilles.csv"
```

Le premier lecteur utilise les 11 observations archivées de 2.3. Les deux autres relisent les sondes, les intervalles d'horloge, l'origine de la règle, les liaisons et les événements de la phase sélectionnée. L'identité des alias ne traverse pas les phases. Les sorties de synthèse doivent être identiques octet par octet. Le programme global vérifie aussi la matrice, les 39 contrôles antérieurs, les deux journaux, les pièces du gel et la cohérence du rapport.

## Frontière des vérifications

Le laboratoire privé dispose de Python 3.12.16 et de cryptography 48.0.1. La commande de relecture de chaque racine privée 2.4 est `bash tools/session24.sh verify`. La collecte est close aux relances scientifiques pour ces deux identifiants. Le mode privé vérifie les sources signées, les fichiers de l’instrument, les observations brutes et les journaux sous verrou. Les points de sauvegarde sont ensuite contrôlés par empreintes. L'exporteur [export24.py](analyse/export24.py) travaille sur ces points et confronte les verdicts à une reconstruction indépendante.

Les exports publics ne permettent pas de refaire l’authentification cryptographique des originaux privés. Ils ne contiennent ni données d'accès ni journaux de transport bruts. Le code inclus dans `phase/` est un différentiel auditable, complété par la référence D6 dans `reference/`. Le ZIP n'est pas un lanceur de laboratoire. Ne pas utiliser le correctif proposé pour reclasser le pilote.

Dans le seul environnement privé, depuis la racine publique avec la variable A définie comme chemin absolu du répertoire continuation de l’acquisition et DEPS comme répertoire des dépendances Python de la reprise, les deux adaptateurs de tests se lancent ainsi.

    python3 -I -B analyse/test_gate24.py "$A"
    TRG_LANE=p2 PYTHONPATH="$A:$DEPS" python3 -B analyse/test_live24.py "$A"

Le premier lecteur utilise le test signé supplémentaire en mode privé. Les 38 cas du mode public sont également inclus dans les 39 du mode privé.
