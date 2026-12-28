# Validation indépendante et limites de la reprise

## Intégrité

La copie principale sur `main` est à `796b068f7323cc06455b6a17346aa0790b81ef3a` sans changement de travail. La branche `experiments/trg-kind-20261227` de `ihsenalaya/trust-revocation-gap` pointe sur `3b4e2d18a7b9ae707c9622fcc2e1520b69b306c4`, enfant direct du premier commit. Le différentiel comporte 1 823 objets dans le seul dossier de campagne. La copie de préparation Git locale matérialise seulement ce sous-arbre. Les autres chemins y apparaissent absents. Aucune restauration ou modification de cette copie n’a été effectuée. Les têtes distantes visibles et l’archive locale ne révèlent pas de suite expérimentale. Le présent relevé est limité à ces emplacements.

La référence a été extraite dans `baseline/` à partir des objets Git. Les 1 823 contenus correspondent à leur objet Git. Les 1 822 sommes du manifeste fourni ont été vérifiées avant rejeu. Le contrôle a relu 208 clés publiques et les journaux correspondants. La copie privée présente 2 404 sommes conformes, son manifeste et quatre fichiers de contrôle supplémentaires. Les 418 événements de début et fin ont été rapprochés par tentative, protocole, plan, horodatage et résultat. Les 42 453 occurrences de charges signées communes ont été rapprochées par identifiant et empreinte. Ce rapprochement inclut des lectures répétées. Le vérificateur de référence dénombre séparément 8 126 signatures principales et 93 519 événements instrumentaux.

Le [contrôle des empreintes](inventory/integrity.json) couvre 3 952 fichiers du dépôt, 19 de la sauvegarde, 2 409 de décembre, 1 823 de l’export et trois archives locales, soit 8 206 entrées. Zéro différence et état Git identique. Pour les fichiers éditoriaux, le contrôle se limite aux octets. Les inventaires de chemins avant et après restent privés. Les espaces Overleaf distants, d’autres copies privées éventuelles, les deux CSV facultatifs de l’audit et les ressources supprimées ne sont pas inclus. Les reçus historiques restent disponibles. Aucun fichier de soumission utilisé comme donnée de mesure.

[Références](inventory/references.json) · [Inventaire de lecture](inventory/review.csv) · [Rapprochement privé](inventory/evidence.json) · [Recette et versions](inventory/RECETTES.md)

## Contrôles effectués

| Contrôle | Constat |
|---|---|
| Référence sous Python 3.12.16 et cryptography 48.0.1 | 78 tests, 198 unités rejouées dont 14 hors plan principal, six chronologies, 45 fichiers identiques |
| Nouvelle copie de collecte | 120 tests Python réussis, y compris les anciens tests adaptés au nouveau contrat |
| Contrôle indépendant | 24 tests réussis, dont huit OCI, onze P3 et cinq de couverture |
| Source TRG | Neuf contrôles sur socket HTTP réelle avec signatures Ed25519, journal et erreur provoquée |
| Go 1.27.5 | Compilation de l’opérateur et de la sonde P1/P4, tests de trgtrace, collector, scheduling et trust réussis. Le paquet policy ne comporte aucun test. La vérification statique Go complète et les tests envtest sur serveur API ne sont pas revendiqués. |
| Reconstruction en dossier vierge | Matrice, identités et files identiques. 29 fichiers dérivés et trois SVG identiques octet par octet |
| Correctifs | `git apply --check` réussit sur les deux bases correspondantes |
| Tentatives de création | Deux sorties 75, sans effet sur le lab. Zéro nouvelle mesure |
| Contrôle de complétude | Sortie 2, 236 unités et 39 contrôles absents, qualifications manquantes |

Les cas négatifs couvrent la sonde manquante, l’intervalle hors cadence, le retour tardif, le PID réutilisé, l’UID ou l’IP différents, la règle existante, l’absence d’attribution, l’API en erreur, le suivi trop court, les chevauchements de fenêtres, la remise à zéro, les doublons, les paires incomplètes, la reprise et les conflits de PUT. Les événements Hubble construits pour les tests restent hors des 40 unités. Les calibrations, les mesures de surcharge en présence de sondes et la fidélité des formats réels sur cette nouvelle cible restent à établir.

Les scripts indépendants relisent les journaux, les statuts, les bornes, les identités et les contrôles de version. Les notes [P1/P4](checks/P14.md), [P2](checks/P2.md), [P3](checks/P3.md), [P5](checks/P5.md) et [OCI](checks/OCI.md) explicitent les critères. Les IC utilisent 10 000 tirages de blocs pour P1/P4 et 5 000 tirages pour les vagues, les paires ou les cas historiques selon l’analyse. Les intervalles temporels sont calculés avant le rééchantillonnage. P4 corrige par Holm la famille des huit tests principaux. P3 exige au moins six contrastes non nuls pour son test des signes. Les six IC de P5 restent descriptifs marginaux.

## Rejeu hors ligne

Dans la livraison privée, démarrer une session Ubuntu 22.04 sous WSL2. La vérification du manifeste principal porte sur les entrées de la livraison au moment du gel final. Un nouveau relevé du lab devra être archivé séparément.

```bash
set -euo pipefail
umask 077
cd "$HOME/trg-azure/trg-kind-20261228t1329z-3b4e2d1"
export R="$PWD" PYTHONPATH="$PWD/runtime/deps" PYTHONDONTWRITEBYTECODE=1
export PATH="$HOME/.local/share/uv/python/cpython-3.12.16-linux-x86_64-gnu/bin:/usr/local/bin:$PATH"
export TMPDIR="$R/tmp"
sha256sum --quiet -c SHA256SUMS
python3 -B -m unittest discover -s tests -v
(cd continuation && python3 -B -m unittest discover -s tests -v)
python3 -B tools/reproduce.py
python3 -B tools/complete.py
```

La dernière commande est intentionnellement bloquante en présence d’une lacune. Le détail initial est enregistré dans [completeness.json](checks/completeness.json). Les quatre fichiers de couverture et les deux plans de collecte sont recalculés séparément de la logique d’avancement du lanceur. Le registre historique conserve ses 190 tentatives principales, leurs reçus et leurs prédécesseurs. L’état d’une future tranche se consulte avec le registre de `continuation/logs/` et le contrôle de complétude.

Pour le rejeu audité isolé, utiliser le même environnement dans une copie jetable de `baseline` créée dans `tmp/`, en excluant son ancien sous-dossier `tmp`. La recette ci-dessous refuse un répertoire déjà existant.

```bash
set -euo pipefail
cd "$R"
d=$(mktemp -d "$R/tmp/replay.XXXXXXXX")
tar -C baseline --exclude=./tmp -cf - . | tar -C "$d" -xf -
cd "$d"
sha256sum --quiet -c SHA256SUMS
mkdir -p tmp
python3 -B -m unittest discover -s tests -v
python3 -B tools/replay.py derivedLocal
python3 -B tools/replay.py --check derivedLocal
```

Prévoir l’espace d’une copie supplémentaire pour ce deuxième rejeu. Les journaux du premier sont déjà fournis. Le manifeste audité reste inchangé. Aucun script de vérification ne déploie un cluster.

## Fichiers partageables et privés

Le dossier complet WSL contient la référence pseudonymisée, les sources et binaires reconstruits, l’archive OCI vérifiée, les dépendances Python et les journaux de contrôle. Les traces historiques privées restent à leur emplacement d’origine. La copie de consultation contient les résultats pseudonymisés, les plans, les scripts d’audit, le diff et des reçus filtrés. Les adresses factices des tests réseau dans la copie de consultation sont remplacées par des adresses réservées à la documentation. Les deux copies ont des manifestes distincts. Aucune clé privée, jeton, configuration d’accès au cluster ou donnée éditoriale n’est incluse dans la copie de consultation. Aucune publication.
