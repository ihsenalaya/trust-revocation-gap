# HTTP05 — vérification locale de l’édition sélective

Le [constructeur de la sonde](../../neuvector/live/health/README.md) fournit le binaire de qualification, l’image HTTP et l’adaptation des lecteurs. Ce dossier vérifie l’assemblage issu de sa commande `edition`. Il ne lance aucune commande Kubernetes ou Azure. Les contrôles hors ligne utilisent Python avec `cryptography` et Bash, via WSL pour la vérification syntaxique sous Windows.

## Figer les entrées avant les mesures

Utiliser un dossier privé neuf hors de l’expérience. `CHECKER` et `HTTP05` sont les digests de manifestes réellement construits, avec le préfixe `sha256:`. `ELF` est le SHA-256 du programme commun aux deux images, sans préfixe. Le chemin `AKS31` désigne le dossier 3.1 contenant le lecteur P2. Ne pas employer les images HTTP04.

```bash
python3 -I -B edition.py --out "$D" --aks "$AKS31" \
  --checker "$CHECKER" --http "$HTTP05" --elf "$ELF"
python3 -I -B edition.py --out "$D" --aks "$AKS31" \
  --checker "$CHECKER" --http "$HTTP05" --elf "$ELF" --check --lock-sha256 "$LOCK"
```

Le premier appel utilise le constructeur vérifié et crée `$D/HTTP05.lock.json`. Conserver son empreinte affichée dans `LOCK`, séparément de l’édition et des acquisitions. Le second appel vérifie les empreintes des fichiers avant d’importer les lecteurs. Les deux appels contrôlent la filiation des dépendances 3.1, le lecteur HTTP, les deux modes d’observation et les trois configurations. Les rendus de contrôle en mémoire ne produisent aucune donnée expérimentale. Le succès de ces appels ne prouve ni le chargement du programme ni l’effet de sa dérogation.

## Raccordement au banc

Utiliser les fichiers générés sous `$D/edition`. Le nouveau `kernel/check.sh` exige les UID, le boot et le contexte du laboratoire. Sur l’hôte privé déjà autorisé, appeler `bash check.sh "$nouvel_id_leaf" "$node" "$registry" dry` puis `execute` à la place de `dry` après validation. Chaque nœud concerné doit être qualifié avec son identité et sa preuve propres. Il faut un nouveau reçu de la cible, dont le digest, l’ELF et les quatre contrôles de santé sont vérifiés. Les anciens reçus restent inchangés.

Pour le premier placement inter-nœuds, reprendre les noms physiques de la paire 01 seulement après sauvegarde, libération contrôlée et vérification de leur disponibilité. Utiliser de nouvelles campagnes, de nouveaux journaux et trois répertoires privés distincts. Les deux premiers bras partagent le même identifiant de campagne. Le troisième ajoute le suffixe `-c`. Choisir `absent` uniquement après vérification de l’absence de l’installation dédiée ou `passive` si elle est encore en observation et si le pont est valide. Garder le même mode pour les trois bras.

```bash
P="$D/edition/pilot/contribution"
python3 -I -B "$P/render.py" --run nv32h-01-1 --nodes "$node0" "$node1" \
  --registry "$registry" --campaign contrast-05-01 --observer "$mode" --out "$active"
python3 -I -B "$P/render.py" --run nv32h-01-2 --nodes "$node0" "$node1" \
  --registry "$registry" --campaign contrast-05-01 --observer "$mode" --out "$reference"
python3 -I -B "$P/combined/build.py" --run nv32h-01-1 --nodes "$node0" "$node1" \
  --registry "$registry" --campaign contrast-05-01-c --observer "$mode" --out "$combined"
```

Suivre le chemin de lancement et de retrait de la [paire](../contribution/README.md) et du [combiné](../contribution/combined/README.md), avec les fichiers de cette édition et le nouveau reçu de cible. `run.sh` reçoit le fichier `case.json`, le reçu et l’action `dry` ou `execute`. Archiver et relire chaque bras en deux copies avant de libérer les noms par la procédure de qualification. Garder les sorties privées hors de l’arborescence des sources gelées. Aucun basculement automatique entre versions d’une image ou entre observateurs.

```bash
python3 -I -B "$P/replay.py" --aks "$AKS31" "$active/dual.json" "$reference/dual.json"
python3 -I -B "$P/combined/review_combined.py" --aks "$AKS31" \
  "$active/dual.json" "$reference/dual.json" "$combined/dual.json"
```

Les lecteurs gardent la fenêtre de 80 s, les 320 créneaux par flux, la sonde de santé locale sans perte, le témoin distant et local, les cinq pertes consécutives, le contrôle d’activation et le retour sous réautorisation. Le bras sans filtre exige la disponibilité continue. Le filtrage combiné ne prouve pas l’attribution de chaque paquet à un mécanisme particulier. La qualification d’exception sur socket locale est distincte du suivi HTTP. L’amélioration de la santé et l’absence de fuite doivent être constatées séparément sur les traces vérifiées. Aucune réintégration de ces bras dans une série antérieure.
