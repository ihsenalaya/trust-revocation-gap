# Rejouer la validation de continuité TCP

## Recalcul sur les traces pseudonymisées

Dans une copie Git du dépôt comprenant le parent, utiliser Python 3 et le module cryptography. Se placer dans `experiments/trg-3-2-aks/pilot/resume39`.

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB replay.py
python3 -IB tests39.py
```

Le rejeu relit les trois journaux par tentative et vérifie l'avis Ed25519 de reprise, les créneaux, l'identité de chaque connexion par port pseudonymisé et instant d'ouverture, les lectures et réponses, la file de la connexion primaire et les transitions vers la réserve puis vers la primaire. Il compare le calcul aux six CSV. Pour les régénérer, copier ce répertoire sans les CSV dans la même arborescence et utiliser `python3 -IB replay.py --generate`. Le comparatif lit les lignes `thin` du [tableau parent](../regrant38/results.csv). Son [rejeu séparé](../regrant38/REJEU.md) vérifie les valeurs initiales. Une case vide indique une mesure non disponible ou non applicable.

L'avis signé lie notamment la génération, l'identité pseudonymisée des deux destinataires, l'horodatage de la carte et l'empreinte du rapport. La clé publique éphémère incluse permet de vérifier la cohérence du message. Le rattachement de la clé au signataire du journal, les UID réels, la vérification des autres signatures et l'identité AKS exigent les archives privées. Le test de validité sur l'horloge de démarrage est exécuté par la sonde. Son relevé brut n'est pas exporté. Les empreintes de l'archive privée et des journaux ne sont pas un horodatage tiers.

## Reconstruction et rejeu privés du pilote

Repartir des [constructions 382 et 383](../regrant38/REJEU.md), identifiées ici par `OUT38`. Utiliser une nouvelle sortie `OUT39` dans un espace privé dont un composant du chemin s'appelle `resume39`. Le programme de contrôle reste celui de 383.

```sh
mkdir -p "$OUT39"
bash build.sh "$OUT38/fast" "$OUT39"
python3 -IB probe39.py "$OUT38/thin/probes.py" "$OUT39/image/probes.py"
python3 -IB check_notify.py "$OUT39/image/exercise"
python3 -IB prepare39.py script "$OUT39"
```

Pour 392, dans une nouvelle sortie, substituer `wait39.py` à `probe39.py` dans la commande de projection. Les autres étapes sont identiques. Les CSV `comparison.csv`, `routes.csv` et `results.csv` distinguent `thin` (383, référence), `standby` (391), `bounded` (392) et `early` (393) par identifiant ou variante. Les colonnes `post_allow_strict` et `post_grant_strict` du résumé combinent les deux cadences. Les dénominateurs par cadence sont dans les colonnes préfixées `primary_` et `fast_`. Le CSV des routes utilise l'horloge de l'offre, avant le choix de la connexion.

Pour 393, copier les dossiers `isolated` et `image` construits pour 392 dans une nouvelle sortie privée sous une racine `resume39`. Dans le répertoire de la copie des sources Go, utiliser le même environnement que pour 391. `LAB` désigne le chemin absolu de la présente livraison.

```sh
export CGO_ENABLED=0 GOWORK=off TRG32_JOURNAL_NAME=trg32-pilot-c-21
python3 -IB "$LAB/notify_early.py"
gofmt -w native.go
go test -mod=readonly -buildvcs=false -run 'RV|Withdrawals32|38|Withdraw34' ./...
go vet -mod=readonly -buildvcs=false ./...
h=$(sha256sum ../image/trg31.o | cut -d' ' -f1)
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.objectSHA=$h" -o ../image/exercise .
python3 -IB "$LAB/check_notify.py" ../image/exercise
```

Pour une nouvelle acquisition autorisée, construire l'image Linux amd64 dans le registre du laboratoire à partir de `$OUT39/image`. Vérifier les digests, les identités Kubernetes, les deux démarrages et l'absence de campagne concurrente. Le lanceur reprend la procédure du parent. Sur le contexte isolé, utiliser un identifiant inédit de la forme `trg32-rx-[ab]39[123][a-z]` et conserver les archives hors du dépôt.

```sh
bash "$OUT39/run.sh" "$RUN" watch "$NODE" "$BOOT" "$CLUSTER_UID" "$AGENT_IMAGE" integrated 0 0 "$CONTROLLER_IMAGE" > "$P/cmd.log"
python3 -IB prepare39.py capture "$P"
```

Le nom du répertoire privé `$P` est celui de la tentative. Vérifier la capture puis appliquer [close.sh](../revoke33/close.sh) sur les seuls objets de cette tentative avec ses fichiers `refs.json` et `names.txt`, dans le même contexte. Conserver la sortie dans `$P/clean.txt`. Utiliser l'inventaire de cette session et un répertoire de projection neuf.

```sh
python3 -IB export.py "$P" "$INVENTORY39" "$AGENT_SHA" "$CONTROL_SHA" "$PUBLIC_OUT"
```

L'export exige le contrôle des signatures, des images exécutées, des générations, de l'application et du détachement, puis impose le même résultat TCP avant et après remplacement des ports par des pseudonymes. Conserver les échecs et les données sources. Une nouvelle exécution ne remplace jamais les mesures publiées.
