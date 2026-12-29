# Rejeu hors ligne et reprise privée

## Archive publique

Prévoir Python 3.12.16 sous Linux, GNU sha256sum et patch. Les tests emploient des sorties temporaires, sans contexte Kubernetes ni accès réseau. Une copie de contrôle 2.2 et l’archive 2.5 contenant ses propres parents sont incluses. Utiliser un espace temporaire suffisant, idéalement 1 Gio. L’exécution de la commande de vérification ne lance aucune mesure.

Depuis le répertoire du ZIP et de son empreinte, exécuter dans un sous-shell

~~~bash
(
  set -euo pipefail
  umask 077
  sha256sum --quiet -c controle-trg-kind-30.zip.sha256
  d=$(mktemp -d)
  python3 -I -B -m zipfile -e controle-trg-kind-30.zip "$d"
  cd "$d"
  sha256sum --quiet -c SHA256SUMS
  rc=0
  python3 -I -B verify.py || rc=$?
  sha256sum --quiet -c SHA256SUMS
  printf 'Code de couverture %s\n' "$rc"
  exit "$rc"
)
~~~

Dans une copie Git, démarrer à la première vérification de SHA256SUMS depuis lecture. Le code de couverture de cette livraison est **2**. Une incohérence donne 3. Le lecteur de cette photographie partielle vérifie explicitement les registres vides et ne permet pas de clôturer la campagne. Toute suite exige une livraison et un vérificateur de couverture versionnés.

La commande refait les vérifications imbriquées de 2.5, reproduit les calculs sur la référence 2.2, extrait la projection d6 puis les analyses de 3.0 et compare les fichiers. Elle exécute les tests et reconstitue le plan. Les [tests P2](p2/README.md) utilisent des entrées contrôlées seulement pour le logiciel. [RQ1](rq1/README.md) est recalculée depuis les projections archivées. Le rejeu public n'authentifie pas les serveurs d'origine. Les archives privées ne sont pas incluses.

## Recalcul partiel et construction facultative

Les commandes suivantes, à partir de lecture, séparent le rejeu statistique, les tests locaux et la construction OCI. Cette dernière requiert Linux amd64 et la même chaîne statique GCC 11.4.0 et libc. Elle n’utilise aucun moteur Docker. L’option --smoke lance uniquement les services construits sur un port local éphémère. Le résultat varie si la chaîne de compilation diffère. Conserver cette divergence.

~~~bash
d=$(mktemp -d)
python3 -I -B reanalyse.py "$d/tables"
diff -qr resultats "$d/tables"
python3 -I -B tests/regression.py
python3 -I -B validite/build.py "$d/images" --smoke > "$d/images.json"
cmp validite/images.json "$d/images.json"
~~~

Voir aussi les [diffs P14](kindnet/plan/changes.patch), [P2](p2/archive.patch), [P3](concurrence/collecte.patch) et le [régulateur autonome](budget/scheduler.py).

## Reprise privée de la cohorte

Depuis la **racine privée 3.0** du laboratoire, avec le Python documenté et uniquement si le volume physique reste à au moins 1 200 Mio, exécuter une fois. Le répertoire de destination doit être neuf. Conserver la capture partielle. En cas de nouvel incident, ne pas effacer de trace pour relancer ce bloc.

~~~bash
(
  set -euo pipefail
  umask 077
  cd lecture/rq1
  exec 9>>../../private/rq1/session.lock
  flock -n 9
  sha256sum --quiet -c gel-suite.sha256
  sha256sum --quiet -c gel.sha256
  python3 -I -B reprendre.py ../../private/rq1/capture ../../private/rq1/suite
  python3 -I -B analyse.py --capture ../../private/rq1/suite ../../private/rq1/resultats-suite
)
~~~

La reprise s'appuie sur le préfixe de 39 réponses, la sélection de 480 CVE et la suite de 489 demandes. Elle ne modifie pas les critères statistiques. Elle nécessite les conditions et quotas des API d’origine. Conserver les nouvelles sorties séparément.

## Voies kind

Le diagnostic privé target.py dépend de la chaîne de verrous et de l’environnement du laboratoire 2.5. Le résultat conservé dans checks/target.json est une observation datée. Le contrôle guard.py est fermé tant que la nouvelle cible n'existe pas. Les composants de collecte sont documentés dans [l'avenant P14](kindnet/AVENANT.md), le [plan réseau](p2/PLAN.md) et le [protocole général](PROTOCOL.md). Aucune commande ne peut lancer légitimement les acquisitions kind dans cet état. La création d'une cible ou le changement d'inventaire ne font pas partie du rejeu.

