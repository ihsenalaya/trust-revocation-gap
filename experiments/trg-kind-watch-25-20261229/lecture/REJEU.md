# Rejouer la livraison 2.5-kind

Le rejeu public s’exécute hors ligne sous Linux avec Python 3.12.16, la bibliothèque standard, GNU `sha256sum` et `patch`. Il n’utilise aucun contexte Kubernetes ni accès Docker. Prévoir un répertoire temporaire accessible en écriture. Les fichiers de la livraison peuvent rester en lecture seule.

Depuis le répertoire où les deux fichiers de contrôle sont enregistrés, exécuter ce bloc dans un sous-shell. Il vérifie l’archive, l’extrait dans un espace neuf et restitue le code réel de la vérification finale.

```bash
(
  set -euo pipefail
  umask 077
  sha256sum --check controle-trg-kind-watch-25.zip.sha256
  d=$(mktemp -d)
  python3 -I -B -m zipfile -e controle-trg-kind-watch-25.zip "$d"
  cd "$d"
  sha256sum --quiet -c SHA256SUMS
  python3 -I -B analyse/tests_publics.py
  rc=0
  python3 -I -B verify.py || rc=$?
  sha256sum --quiet -c SHA256SUMS
  printf 'Code de couverture %s\n' "$rc"
  exit "$rc"
)
```

Le code 0 exige les preuves des deux phases, la couverture de 420 unités, les qualifications, les contrôles et les reçus de sauvegarde et de fermeture. Le code 2 signale une campagne ou une fermeture incomplète. Le code 3 signale une divergence. Le lot parent 2.4 inclus garde son propre vérificateur et son code 2. Un résultat expérimental défavorable peut compter dans la couverture.

## Vérification ciblée de P2

Depuis la racine extraite, le bloc suivant produit des sorties distinctes dans un autre répertoire. Il recalcule les observations du contrôle instrumental et de l’acquisition séparément.

```bash
set -euo pipefail
r=$(mktemp -d)
python3 -I -B diagnostic/publier.py --public export/d02/observations.json "$r/d02"
diff -qr export/d02 "$r/d02"
for p in instrument acquisition
do
  options=()
  if test "$p" = instrument; then options+=(--instrument); fi
  python3 -I -B analyse/flux/replay.py "export/$p/observations" "$r/$p" "${options[@]}"
  diff -qr "export/$p/synthese" "$r/$p"
  python3 -I -B analyse/segments25.py "export/$p" "$r/$p.csv"
  cmp "export/$p/veilles.csv" "$r/$p.csv"
done
```

Le calcul des verdicts repart des quatre flux et des événements projetés. Il confronte ensuite les résultats aux verdicts privés. Le lecteur de segments reconstitue la séquence des événements, les versions opaques et le dernier segment normal par ressource. Le vérificateur global contrôle aussi D01 au code 2, les sessions d’horloge, les empreintes des couches successives et la filiation des journaux, puis compare les rapports et tableaux régénérés octet par octet.

## Limites de vérification

Les sources privées de confiance et les identifiants originaux ne sont pas distribués. Les signatures sont vérifiées dans le laboratoire par le rejeu privé avec `cryptography` 48.0.1. Les alias permettent de tester les égalités, les changements d’identité et les jointures. Les décalages de temps conservent les différences internes. Un alias identique dans deux phases ne désigne pas nécessairement la même entité. Les empreintes des pièces relient les reçus aux originaux privés. Le lecteur public ne peut ni authentifier à nouveau chaque objet brut à partir d’un alias, ni attester à lui seul l’identité physique du laboratoire.

Ne pas utiliser les couches de code publiées pour lancer une collecte. Elles sont partielles, sans accès ni données d’exploitation. Les commandes de rejeu ne provisionnent et ne ferment aucune ressource.

Pour cette livraison le code attendu est **2**. L’acquisition est complète. La procédure de fermeture a conservé la cible après la divergence de deux UID système. La [validation](VALIDATION.md) décrit les contrôles exécutés.
