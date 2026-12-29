# Rejouer TRG 3.1

Utiliser Linux amd64, Python 3.12.16 et une extraction neuve. Pour les étapes hors Python, disposer des versions indiquées dans [VALIDATION.md](VALIDATION.md). Le manifeste de livraison est SHA256SUMS. Les versions instrumentales sont figées dans plans/freeze.sha256. Le ZIP et le dossier lecture contiennent les mêmes octets. Les binaires volumineux et le matériel privé n’en font pas partie.

~~~bash
set -euo pipefail
umask 077
sha256sum --quiet -c controle-trg-31.zip.sha256
dest=$(mktemp -d)
python3 -I -B -m zipfile -e controle-trg-31.zip "$dest"
cd "$dest"
sha256sum --quiet -c SHA256SUMS
python3 -I -B verify.py
rc=0
python3 -I -B verify.py --field || rc=$?
test "$rc" = 2
sha256sum --quiet -c SHA256SUMS
~~~

Le premier code 0 atteste uniquement l’intégrité et les recalculs logiciels. Le second contrôle recalcule puis refuse la complétude, code 2. Les données de tests unitaires sont éphémères. Les 160 échanges de bouclage ne constituent pas une mesure de révocation.

## Référence complète et logiciels compilés

Depuis lecture, définir REPO comme le chemin absolu de la copie Git contenant le parent 124b336. Les commandes suivantes ne changent pas le répertoire de travail Git. Le lecteur historique exige également les bibliothèques documentées par C1. Prévoir un volume temporaire suffisamment grand. Les outils de compilation n’interrogent ni le cluster ni Docker.

~~~bash
work=$(mktemp -d)
parent=124b336251f14b3e25f34b710d4a5b9691485df7
test "$(git -C "$REPO" rev-parse "$parent:operator")" = adf00586b5ac594ca779f1dba1b24a26ca570bd6
git -C "$REPO" show "$parent:experiments/trg-contre-audit-20261229/controle-trg-contre-audit.zip" >"$work/c1.zip"
python3 -I -B tools/history.py "$work/c1.zip"
git -C "$REPO" archive "$parent" operator/api operator/cmd operator/internal operator/config operator/go.mod operator/go.sum | tar -xf - -C "$work"
OP="$work/operator"
export TMPDIR="$work" GOCACHE="$(go env GOCACHE)"
export CLANG=clang-15
bash tools/rebuild.sh "$OP" "$work/output"
~~~

Cette commande suppose l’environnement Python avec cryptography pour la génération locale de clés éphémères, CPython autonome pour les couches et les dépendances Go préchargées et vérifiées. Vérifier les hachages dans checks/clang.sha256 si les paquets Ubuntu locaux sont employés. Aucune clé ne doit entrer dans un répertoire de publication. Les chemins et noms de nœuds du rendu de test ne désignent aucune cible réelle. La reproduction octet par octet peut dépendre de la distribution des bibliothèques. Une divergence exige un inventaire et une version séparés.

## Régression et intégration API

Les tests additionnels démarrent un serveur API et un etcd locaux temporaires exclusivement en boucle locale, sans nœud, sans Docker et sans kubeconfig de l’utilisateur. Les binaires vérifiés sont ceux de [controller-tools envtest v1.29.0](https://github.com/kubernetes-sigs/controller-tools/releases/tag/envtest-v1.29.0), empreinte publiée dans [l’index des distributions](https://github.com/kubernetes-sigs/controller-tools/blob/HEAD/envtest-releases.yaml). Utiliser une archive locale de confiance dans ENVTEST_TGZ. Définir OP, TMPDIR et GOCACHE comme ci-dessus. Travailler hors de tout cluster.

~~~bash
printf '%s  %s\n' 256020ab84ee6d8d55bd7a25f6abbfeefebade0d8d17cd7c3d1c3b08a9b4859454e97f4972dae8ba31388a4c70c5cc0828c4ff91308d76d65286a592586fbf96 "$ENVTEST_TGZ" | sha512sum -c -
mkdir "$work/assets"
tar -xzf "$ENVTEST_TGZ" -C "$work/assets" --no-same-owner --no-same-permissions
export KUBEBUILDER_ASSETS="$work/assets/controller-tools/envtest"
bash regression/replay.sh "$OP" "$KUBEBUILDER_ASSETS"
bash integration/integration.sh "$OP"
~~~

Le premier script exige la reproduction d’un échec précis sur la borne entière du test historique. Il applique [le correctif de test](regression/bound.patch) dans une copie temporaire, puis relance les paquets internes. Aucun correctif à cette propriété n’est appliqué au contrôleur. Le second exerce la réconciliation API dans un autre environnement isolé. Les contrôles terrain exigent une autre admission et suivent [la procédure de préparation](deploy/README.md).

## Exploitation future

- [Sondes et vérifieur](verifier/README.md) et [processus](runtime/README.md). Code 2 si une preuve est insuffisante. Préserver les données de chaque tentative, même en cas d’erreur.
- Pour un coffre privé de répertoires P2 nommés par run, conserver hors bande un dictionnaire JSON run vers SHA-256 du pins.json, et son empreinte dans le journal. Exécuter `python3 -I -B analysis/paired.py "$VAULT" "$SEALS" --sha "$EXTERNAL_SHA"`. Agrégation descriptive des blocs complets uniquement. Les premières tentatives invalides et les reprises doivent rester au registre externe. Un scellement local rétrospectif n’authentifie pas une acquisition.
- [Supervision](monitoring/README.md). Les règles et le dashboard sont des configurations. Aucun graphique de service équivalent à une mesure ne peut être rendu en l’absence de séries réelles.
