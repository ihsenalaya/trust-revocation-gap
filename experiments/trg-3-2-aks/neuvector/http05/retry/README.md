# HTTP05-R, reprise bornée à la paire 01

Le premier bras H5 a quitté le contrôle de fraîcheur préalable avant l'ouverture de la fenêtre. La capture technique et son journal scellé restent réservés. La nouvelle ligne 01-1 porte le SHA-256 de la capture dans *retry_of*. Le second bras H5 n'avait pas démarré. Sa première exécution dans cette paire possède la même filiation de paire et un *retry_of* vide. Aucun bras H5R n'est imputé à H5, aux qualifications ou aux campagnes historiques.

Les deux images connaissent les seize noms physiques en *-h5r* et refusent les noms antérieurs. Cette édition du lanceur admet exclusivement la paire 01. Le changement de nom atteint l'ancre de décision, le journal, le Pod, les signatures, l'agent et le pont. Le pont contrôle les quatre empreintes des fichiers montés avant de charger le plan dans son processus dédié. Le retrait et la restauration par NeuVector restent interdits au bras TRG32. Le transport est celui de H5-Pool np15 avec une expression de nom ajustée. Le contrôle final exige toujours une fraîcheur de 1 100 000 µs. Les quatre flux, placements, débits et fenêtres demeurent ceux de HTTP05.

## Reproduction locale

Exécuter depuis ce répertoire avec Python et cryptography. *work* est le dossier privé contenant les parents HTTP05 et *base31* la copie des sources AKS 3.1. Les chemins de sortie des rendus doivent être neufs. Les contextes utilisent les mêmes Dockerfiles et arguments de construction que HTTP05. Le script ne contacte aucun service distant.

~~~sh
python3 -I -B contexts.py http "$work/build-http05/http" "$work/http05r-acr-http"
python3 -I -B contexts.py control "$work/ht05-notification/control" "$work/http05r-acr-control"
http=sha256:1cbd401b8cf043510bd84bfbd984d2ecc421f03036b739d413e1d5a52ccbe133
control=sha256:e3d9a9f279e3ccf5c6edd1420d3c5e0fd6fec0b7744fcedddc04093915b48466
tools="$work/h05r-named"
original="$work/h05-named"
python3 -I -B make.py --root "$work/h05-event" --http "$http" --control "$control" --out "$tools"
python3 -I -B test_retry.py --root "$work/h05-event" --tools "$tools" --original "$original" --captures "$captures"
~~~

SHA-256 de l'inventaire des contextes HTTP et contrôleur, puis des outils régénérés.

~~~text
fbb54943616d25c3953aabadded41e0ee480311aab8272bbe7758c4cd3ce0a39  HTTP
67c7e363aaf1b1e673b43e6a11fd1d52a172368c01aac6b906d227c2c9112856  contrôleur
865c8cb587e04ac53f53c3b2ffcbfac8a746c54d81342ac7616e9938f572bddb  outils
~~~

*captures* désigne la racine privée des bras. Le test et le rendu relisent les deux archives originales, le reçu du pont, les flux de démarrage, les sept engagements signés et leurs ancres, le journal final et ses liens. Une observation commencée ou une autre tentative enregistrée interdit la reprise. La validation hors ligne porte sur les copies déjà relues et leurs empreintes. L'exclusivité sur le cluster et la durée restante de la clé du pont relèvent des contrôles du lanceur avant démarrage.

~~~sh
for i in 1 2; do
  run="nv32h-01-$i-h5r"
  python3 -I -B launch.py --original "$original" --captures "$captures" --tools "$tools" \
    --run "$run" --phase comparison --campaign nv32h-h5r --nodes "$node0" "$node1" \
    --registry "$registry" --http "$http" --out "$captures/comparison-$run-np15" || exit 1
done
~~~

Ces deux rendus ne démarrent aucune mesure. Pour les deux passages successifs, garder le chemin H5-Pool, son exclusivité, le contrôle des UID, le lancement à blanc puis l'exécution, les quatre fichiers d'entrée contrôlés par empreinte et la double sauvegarde. Employer exclusivement les outils de *$tools/comparison/edition/neuvector/live* pour les captures et la préservation. Le script de retrait préserve le journal signé. L'interface PowerShell autorise sa sauvegarde et sa vérification uniquement. Toute nouvelle interruption technique nécessite une identité physique distincte, une nouvelle preuve d'éligibilité et une édition dérivée séparée. Ne jamais remplacer un rendu ou relancer un bras mesuré.

## Relecture

~~~sh
python3 -I -B check.py --original "$original" --tools "$tools" --aks "$base31" \
  --single "$captures/comparison-nv32h-01-1-h5r-np15/dual.json"
python3 -I -B check.py --original "$original" --tools "$tools" --aks "$base31" \
  --captures "$captures" --pairs 1 --out "$public" --write
python3 -I -B check.py --original "$original" --tools "$tools" --aks "$base31" \
  --captures "$captures" --pairs 1 --out "$public" --check
python3 -I -B check.py --pairs 1 --out "$public" --public --check
~~~

Le mode individuel ne produit aucun chiffre de comparaison. La paire exige deux relectures complètes avec les signatures, la filiation inscrite dans le tar, le contrôle des identités et fenêtres, les relevés de transport, la correspondance des mesures et l'absence de doublons. Le contrôle public vérifie les tableaux, les dénominateurs et leurs empreintes. Il ne reproduit pas l'authentification des pièces privées. Les sorties agrégées éventuelles sont h5r-01.csv, h5r-01-delays.csv, BILAN_H5R_01_FR.md et leurs empreintes.
