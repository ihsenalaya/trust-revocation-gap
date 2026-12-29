# Rejeu et reprise

## Contrôle hors ligne

Depuis cette arborescence dans une extraction neuve, sous Linux avec Python 3.12.16 et sha256sum. Définir PY_CRYPTO vers un Python disposant de cryptography. Le chemin par défaut est /usr/bin/python3. Le rejeu logiciel n'a besoin ni de Docker, ni de jeton Azure, ni de kubeconfig.

```sh
sha256sum --quiet -c SHA256SUMS
python3 -I -B tools/check.py
python3 -I -B tools/status.py
```

Le contrôle hors ligne retourne 0 quand les preuves et les registres de cette livraison sont reproductibles. Le registre de terrain renvoie 2 car les 34 positions Kubernetes sont non exécutées. Le [rejeu des quatre contrôles](tools/replay_local.py) et celui du [contrôle couplé](bridge/https/replay.py) recalculent les résultats depuis les journaux projetés et compressés. Les tests de jointure rapprochent les décisions, admissions et acquittements. Les checksums n'authentifient pas un auteur. Les journaux d'origine et matériels de signature demeurent en privé.

## Reproduire les contrôles avec de nouveaux identifiants

Réserver des dossiers neufs hors de Git et un banc sans processus concurrent. Utiliser uniquement des ressources isolées. Les seconds essais ne remplacent jamais les premiers. Pour les quatre contrôles de trafic sur boucle locale, prévoir environ six minutes. Les trois autres commandes sont indépendantes.

```sh
umask 077
python3 -I -B traffic/suite.py "$SORTIE_NEUVE"
python3 -I -B deploy/preflight.py
python3 -I -B provenance/images.py
python3 -I -B -S orchestrator/effects.py "$TABLES_TERRAIN"
```

Le préflight WSL retourne 75 en l'absence de candidat. L'option `--clock FICHIER_NEUF` ajoute les 481 triplets sur 120 s. Un passage logiciel sur WSL ne vaut jamais admission du cluster. Le lecteur de terrain attend le format décrit en tête de [effects.py](orchestrator/effects.py).

Pour de nouveaux tests locaux, OP est une extraction en lecture seule de l'opérateur du parent 43d6347. Vérifier les sources avec les empreintes des fichiers sous control. Les binaires envtest de Kubernetes 1.29.0 sont vérifiés par les scripts. Les détails et les paramètres sont dans [control](control/README.md), [bridge](bridge/README.md) et [deploy](deploy/DRY.md). Ne jamais positionner USE_EXISTING_CLUSTER. Ces scripts imposent l'API temporaire de test. Utiliser Go 1.27.5, Clang 15 avec bpfel, le cache Go des dépendances gelées et un dossier temporaire privé.

```sh
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
export CLANG=clang-15
bash control/build.sh "$OP" "$SORTIE/control" build
bash control/build.sh "$OP" "$SORTIE/decision" envtest
sh enforcer/build.sh "$SORTIE/agent"
(cd deploy && bash dry.sh "$OP" "$SORTIE/schemas")
(cd bridge && bash run.sh "$OP" "$SORTIE/couplage")
python3 -I -B deploy/contexts.py "$SORTIE/control" "$SORTIE/agent" "$SORTIE/contextes"
```

Pour une revérification amont en ligne hors banc, `python3 -I -B provenance/images.py --online "$COSIGN" "$DOSSIER_NEUF"` examine les deux tags gelés et les manifestes, sans les lancer. Cosign 2.5.3 est lui-même épinglé par empreinte. Les [reçus ACR](checks/acr.json) concernent uniquement les trois images TRG. L'outil contexts.py fabrique trois contextes fermés. Une construction locale équivalente avec Docker utilise `docker build --platform linux/amd64 "$SORTIE/contextes/agent"` et les deux dossiers analogues. Ne pas tirer d'image sur le banc. L'identifiant de manifeste peut différer si la construction change, y compris les métadonnées.

Le registre temporaire a été supprimé. Pour reproduire la construction Azure, il faudrait une nouvelle autorisation chiffrée, un registre Basic privé dédié sans admin ni accès anonyme et uniquement les trois contextes précédents. Aucun accès Azure n'est prévu depuis le cluster. Dans le registre préalablement autorisé, la commande employée par rôle est `az acr build -r "$REG" -g "$RG" --platform linux/amd64 --timeout 300 --image "trg31/$role:bg1" "$SORTIE/contextes/$role"`. Vérifier les trois reçus avec [acr_verify.py](deploy/acr_verify.py) depuis le poste d'assemblage. Il vérifie chaque couche et les fichiers attendus sans extraire de tar sur disque. Un autre build impose ses propres digests et un nouveau gel.

## Intégrité

[tools/protect.py](tools/protect.py) permet de capturer HEAD, état, index logique, deux diffs et arbre parent. Le mode inventory attend la correspondance privée des cinq racines et les deux inventaires 2.0 originaux. Les chemins et les fichiers éditoriaux ne font pas partie de cette distribution. Pour chaque borne utiliser des destinations distinctes, puis comparer.

```sh
python3 -I -B tools/protect.py capture "$SOURCE" "$DEPOT_PARENT" "$BORNE"
python3 -I -B tools/protect.py inventory "$BORNE" "$RACINES" "$AVANT_20" "$APRES_20"
python3 -I -B tools/protect.py compare "$BORNE_INITIALE" "$BORNE_FINALE"
```

L'accès aux originaux privés est indispensable pour répéter ce dernier contrôle. L'égalité des deux reçus publiés peut se vérifier hors site. Le [mode opératoire terrain](deploy/README.md) est distinct du rejeu.
