# HTTP05 avec transport local H5-Pool

Ce rendu s’applique aux 16 positions nominales avant leur première mesure. Les noms logiques, les images, les deux nœuds, le pont NeuVector et les fenêtres restent ceux de `h05-named`. La qualification HTTP05, HTTP04 et les reprises R1/R2 restent séparées. Une capture H5-Pool porte le suffixe de stockage privé `-np15`. Le rendu ne remplace jamais un dossier existant.

## Correction du contrôle de fraîcheur préalable

Le rendu précédent a rencontré une interruption technique avant le démarrage du trafic. Son journal reste réservé. Une lecture du candidat pouvait être suffisamment récente à la réception mais trop ancienne au terme des vérifications. Aucune valeur issue de cette tentative ne contribue aux comparaisons.

Cette version réutilise le proxy authentifié pour les lectures de l’ancre, du canal et du journal. Les deux premières restent concurrentes. La troisième lecture encadre toujours le contrôle. Chaque appel exige un HTTP 200 et le contrôle de fraîcheur final reste fixé à 1 100 000 µs. La liste de lecture est limitée aux ressources du bras et ajoute uniquement le canal de décision. Le contrôle complémentaire de lecture refuse aussi un nom de canal voisin.

## Changement isolé

Le script de gestion vérifie les prérequis, démarre un seul processus `kubectl proxy` dans le conteneur de gestion et utilise exclusivement une socket Unix dans un répertoire privé. Aucune écoute TCP, aucun transfert de jeton au pont ou aux Pods. Le client API utilise le contexte existant. Le filtre limite les lectures aux six chemins nommés du journal, de l’évaluation, du Deployment, du ReplicaSet, du Pod et de l’ancre. Avant la sonde, la méthode HEAD sur le journal et la lecture de la racine doivent chacune renvoyer 403.

Chaque lecture repart de zéro vers l’API par le transport réutilisable. Une erreur ou une réponse autre que 200 arrête l’opération. Le client local fixe trois secondes par requête et n’effectue aucune relance explicite. Le pont, ses vérifications, la séparation des clés et les limites de fraîcheur restent intégralement en vigueur. La fermeture cible le processus fils dont l’argument de socket a été vérifié et exige un reçu. Le processus et son répertoire temporaire sont limités à ce bras.

Les deux bras effectuent le contrôle préalable de sept lectures. Le bras NeuVector avec retrait effectue ensuite, pour chacune des deux actions, trois instantanés de sept lectures. Chaque instantané commence par le journal, lance les cinq lectures indépendantes en parallèle, puis relit le journal. Les témoins et le bras TRG32 n’envoient aucun ordre de quarantaine NeuVector. Le lecteur refuse les relevés d’une action inattendue ou incomplète.

## Recette hors ligne

Depuis ce dossier, sous Linux avec kubectl, Python, OpenSSL, Bash, jq et curl avec UnixSockets, sur une arborescence privée réservée au rendu et à la relecture.

```bash
python3 -I -B render.py --tools "$named" --run nv32h-01-1-h5 --phase comparison \
  --campaign nv32h-h5 --nodes "$node0" "$node1" --registry "$registry" \
  --http sha256:fa78c7943b5c53e5aebf73b389f20a250015bbfb4d22355b066b2a548d50cc8b \
  --out "$arm"
bash -n "$arm/run.sh"
POOL_TEST_RUN_SH="$arm/run.sh" python3 -I -B test_pool.py
python3 -I -B test_reader.py
```

Le test TLS crée un serveur éphémère limité à la boucle locale avec une autorité de test, une identité fictive et un contexte isolé sans aucun accès au laboratoire. Il vérifie les réponses successives, la réutilisation des connexions côté serveur, les erreurs, les filtres et la séquence réelle de 21 lectures du script épinglé. Les cas du lecteur sont entièrement en mémoire, hors résultats. Le lancement sur le laboratoire conserve les commandes `dry` et `execute` de HTTP05 avec vérification externe des empreintes. Le nouveau `run.sh` commun aux deux bras doit avoir l’empreinte `26b3c4501ba0290d6af0c8a62c6ad13683014a8b6e427826595383b2ca6ce06d`. Le transport et le script ont chacun une empreinte distincte dans le reçu.

## Rejeu

```bash
python3 -I -B review.py --tools "$named" --aks "$aks31" --single "$arm/dual.json"
python3 -I -B review.py --tools "$named" --aks "$aks31" --captures "$captures" --pairs 1 --out "$out" --validate
python3 -I -B review.py --tools "$named" --aks "$aks31" --captures "$captures" --pairs 1 --out "$out" --write
python3 -I -B review.py --tools "$named" --aks "$aks31" --captures "$captures" --pairs 1 --out "$out" --check
python3 -I -B review.py --public --pairs 1 --out "$out" --check
```

Le mode privé garde la lecture double, les signatures, les jointures individuelles et le traitement strict des renouvellements tardifs de `report_tail.py`. Il reconstitue le lanceur et exige les deux reçus du transport ainsi que chaque lecture dans sa fenêtre. Une paire complète seule est exportable. Le contrôle public porte sur l’intégrité et la cohérence des tableaux.

Le tableau des délais sépare décision, écriture du journal, entrée du pont, instantanés Kubernetes, requêtes NeuVector, intention de PATCH, réponse, relecture et confirmation indépendante. Les cinq lectures concurrentes occupent l’intervalle entre leur premier départ et leur dernière fin. Les durées observées par le client incluent le coût de la gestion. Les horloges de machines différentes restent soumises aux bornes d’incertitude de HTTP05. Le coût CPU des Pods ne comprend pas le proxy de gestion. Le nombre de connexions TLS effectivement réutilisées sur AKS n’est pas instrumenté. La vérification locale du transport ne mesure aucun gain AKS et ne remplace pas un témoin apparié.
