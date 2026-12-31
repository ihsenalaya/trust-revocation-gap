# HTTP04, journaux séparés R1 et R2

Le journal d'origine reste en place. Le contrôleur embarque une table de noms, l’application vérifie le nom, le pont lie la décision signée au journal et au Pod. Changer seulement le nom de la ConfigMap invaliderait ces contrôles. Chaque édition dispose de noms physiques, de deux images et d’une table d’affectation propres. Les noms, l’UID de journal, les UID des objets, la génération et les clés restent contrôlés. Le même programme eBPF et le même code HTTP sont conservés.

* R1 couvre seulement la paire supplémentaire 01. Le premier bras initial reste un résultat défavorable valide. Le nouveau premier bras sert de référence aux nouveaux binaires. Le retrait du second bras initial a été suivi d’une réautorisation puis de l’état signé `Unknown` pendant la récupération. Le lecteur initial rejette l’archive. Le second bras de R1 porte le lien `retry_of` vers cette archive.
* R2 porte sur les paires 02 à 08. La tentative 02-1 initiale a quitté le contrôle de fraîcheur avant la mesure. L’éditeur relit les deux copies et le reçu local du journal. Il refuse un retrait déjà émis, un départ de trafic, une autre cause ou un journal différent. Les bras sans antécédent ont un `retry_of` vide.
* Les qualifications et les tentatives antérieures restent hors des deux bilans. Aucun bras initial n'est apparié avec une autre version. Le témoin sans retrait conserve ses champs inapplicables vides.

Pendant la préparation, le contrôle attend un candidat frais parmi les lignes terminées du watch. Tous les contrôles du journal, de l’ancre et du canal restent obligatoires après cette sélection. La limite de 1,1 s après vérification et le plafond de recherche de 10 s restent inchangés. Le départ est aligné par `../cadence.py` avant la fenêtre HTTP. La publication d’une décision n’établit pas à elle seule une perte de connectivité.

## Construction et rendu en privé

Exécuter depuis ce dossier. `$py` doit fournir Python et cryptography. `$base` désigne la racine expérimentale AKS 3.1. Les répertoires de sortie doivent être neufs. Les contextes parents doivent avoir exactement les empreintes vérifiées par les scripts. Les images doivent ensuite être construites séparément et référencées par les digests issus du registre.

```powershell
$nv = "$work/nv32-26123102"
& $py -I -B build.py control "$work/acr-nv32-v1" --out "$work/acr-nv32-r1-control"
& $py -I -B build.py http "$work/acr-nv32-http04" --out "$work/acr-nv32-r1-http"
& $py -I -B build2.py control "$work/acr-nv32-v1" --out "$work/acr-nv32-r2-control"
& $py -I -B build2.py http "$work/acr-nv32-http04" --out "$work/acr-nv32-r2-http"
& $py -I -B edition.py --parents "$nv/comparison-nv32h-01-1-np8" "$nv/comparison-nv32h-01-2-np8" --aks $base --control $ctrlDigest --http $httpDigest --out "$work/nv-r1-tools"
& $py -I -B edition2.py --parents "$nv/comparison-nv32h-02-1-np8" --control $ctrlDigest2 --http $httpDigest2 --out "$work/nv-r2-tools"
```

Sous chaque racine produite, utiliser exclusivement les outils de `experiments/trg-3-2-aks/neuvector/live`, avec les mêmes arguments que pour les scripts d’origine. Employer `series.py --phase comparison`, sans second alignement. Les identifiants sont `nv32h-01-1-r1` et `nv32h-01-2-r1` pour R1, puis `nv32h-02-1-r2` à `nv32h-08-2-r2` pour R2. Conserver un seul bras actif, les deux originaux archivés, la relecture via `fetch.py` et les étapes `preserve` puis `verify` du script local `retire.ps1`. Aucune libération de journal. Utiliser un processus Python distinct par édition. Le sous-processus du pont vérifie les sources montées, charge la table de son édition pour sa seule invocation et ne modifie aucun fichier du pont. La clé, la vérification TLS, le verrou et l’échéance restent ceux de l’installation autorisée.

## Contrôles hors cluster

```powershell
& $py -I -B check.py --wsl --http-parent "$work/acr-nv32-http04" --control-parent "$work/acr-nv32-v1" --aks $base --parents "$nv/comparison-nv32h-01-1-np8" "$nv/comparison-nv32h-01-2-np8"
& $py -I -B check2.py --shell --http-parent "$work/acr-nv32-http04" --control-parent "$work/acr-nv32-v1" --preflight "$nv/comparison-nv32h-02-1-np8"
& $py -I -B check_report.py
```

Les essais logiciels ne créent aucun résultat de mesure. Le test du watch utilise Bash et jq.

## Export de paires entières

Après sauvegarde, les dossiers privés de chaque bras doivent contenir `dual.json`. Le script reconstitue le manifeste des outils, compare tous les octets du répertoire d’édition, puis applique le lecteur privé de chaque bras et le rejeu de la paire. Il vérifie également les identités disjointes, l’absence de chevauchement et l’homogénéité des conditions comparées. Le module `export.py` d’origine recalcule les effectifs et les coûts. Les règles numériques de `bilan.py` sont conservées. Seuls changent les noms de version, la portée du compteur et les liens. Toute paire absente ou incohérente bloque la production du lot demandé avant écriture.

```powershell
$out = "$root32/results/nvhttp"
& $py -I -B report.py --edition r1 --pairs 01 --tools "$work/nv-r1-tools" --aks $base --captures $nv --out $out --write
& $py -I -B report.py --edition r1 --pairs 01 --tools "$work/nv-r1-tools" --aks $base --captures $nv --out $out --check
& $py -I -B report.py --edition r2 --pairs 02 03 --tools "$work/nv-r2-tools" --aks $base --captures $nv --out $out --write
& $py -I -B report.py --edition r2 --pairs 02 03 --public --out $out --check
```

L’exemple R2 suppose les deux paires complètes. Adapter la liste à ce qui est disponible. Les sorties suivent les formes `r1-01.csv`, `r2-02.csv`, `BILAN_R2_02-03_FR.md` et les empreintes adjacentes `.sha256`. Toute sortie différente déjà présente est refusée. Le contrôle `--public` recalcule les tableaux à partir des CSV et vérifie leurs empreintes. Il ne peut authentifier les journaux privés à lui seul. Dans le CSV, `counted=False` exclut la série historique, `counted_in_edition=True` concerne uniquement l’édition indiquée. La valeur de `plan_sha256` est calculée sur le JSON canonique sans saut de ligne final.
