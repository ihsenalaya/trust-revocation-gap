# Contrôle sélectif P2 hors série

## Ce que permettent les huit essais historiques

Dans la livraison 3.1, le tableau public `direct88/p2.csv` distingue six quarantaines (01, 02, 03, 05, 07 et 08) avec perte de joignabilité puis récupération, et deux témoins (04 et 06). Les huit lignes portent HTTP_ONLY et INCONCLUSIVE. Le lecteur de la collecte, `direct88/p2/read88.py`, filtre la liste par le nom de la politique aux lignes 306 et 386. Il contrôle bien le propriétaire, le sélecteur, l'UID et les deux directions. Ce filtre ne recense pas les autres règles susceptibles d'agir. L'analyse de `direct88/p2/p2analyze.py` (lignes 209 et 236) réserve explicitement l'attribution. Les sources et le schéma d'archive n'exposent ni paquet individuel assorti d'un verdict Hubble, ni preuve indépendante d'une règle réalisée à cet instant. Un recalcul du temps après le premier GET positif de la politique ne comblerait aucune de ces deux lacunes. Les archives privées n'ont pas été consultées pour cette lecture du code.

## Intervention distincte

Un client en trg31-hc-u contacte deux Pods indépendants en trg31-hc-a sur le même nœud Linux amd64. Les trois exécutent la même image ACR épinglée par le rendu historique, sans jeton de compte de service, sans accès hôte et sans privilège. Le client contacte uniquement les IPv4 des deux Pods créés dans cette exécution sur TCP/8080. Les serveurs effectuent en parallèle des GET sur leur propre boucle locale. Chaque GET /shop crée une socket, sans reprise, à une cadence de 250 ms et avec un délai de 180 ms. La réponse contient l'UID du serveur et un identifiant par requête. Chaque réponse reçue est rapprochée côté serveur du numéro, du port source, de l'adresse et de l'heure. Les traces restent privées.

Une unique NetworkPolicy isole les entrées de la cible. Aucune politique ne doit sélectionner l'un des trois Pods avant l'exposition. Une autre politique non applicable reste en place. Le contrôle utilise les sélecteurs complets des deux inventaires, six recensements des Pods et politiques ainsi que deux relectures des événements des politiques depuis leur resourceVersion initiale. Un échec de la relecture ou une autre modification de politique pendant ce contrôle empêche la confirmation. Le script retire uniquement cette politique après relecture identique, avec préconditions UID et resourceVersion. Il ne supprime pas les Pods. Une interruption avant le retrait impose de relire les preuves et l'inventaire avant toute intervention manuelle.

Le script encadre la création et le retrait par deux lectures successives de l'horloge du client. L'intervalle de référence de 60 s commence après le retour de la création, celui de 15 s après la vérification d'absence. Les bornes de latence tiennent compte de l'incertitude sur l'instant exact d'acceptation API. Le délai de création ne renseigne pas sur l'instant d'installation dans le noyau. La vérification contrôle boot, espace de temps Linux, ordre, encadrement UTC et dispersion de 5 ms, sans affirmer une synchronisation UTC externe.

Le verdict OBSERVED exige cinq succès initiaux par flux, au moins cinq pertes consécutives du client vers la cible suivies d'une perte maintenue sans réception serveur jusqu'au retrait, les trois témoins sans interruption et cinq succès consécutifs maintenus jusqu'au terme de la fenêtre de récupération. Toute lacune de cadence non permise, confusion d'identité ou preuve manquante rend le contrôle INCONCLUSIVE. Une conservation de la joignabilité ou une rupture d'un témoin sur un suivi complet donne FAILED. Les compteurs de la fenêtre sont calculés sur les requêtes complètement incluses. Les bornes peuvent donc exclure une requête qui chevauche une limite.

Cette intervention contrôlée ne teste ni la signature, ni l'opérateur, ni la sortie du Pod, ni les sessions déjà ouvertes. Le suivi des politiques Kubernetes ne couvre pas d'éventuelles règles Cilium globales, le trafic hors des sondes ou la causalité individuelle. Un effet sélectif et réversible reste distinct d'une attribution paquet/règle. Le champ packet_rule_attribution reste INCONCLUSIVE. Ce contrôle n'ajoute aucune unité aux huit historiques.

## Exécution et vérification

Utiliser un identifiant neuf, la valeur du registre sans protocole et un nœud déjà qualifié. Les tests hors réseau sont des fixtures en mémoire et ne produisent aucune observation terrain.

```sh
python3 -I -B test_p2.py
python3 -I -B render.py --node "$NODE" --registry "$REGISTRY" --run trg32-p2-01 --out cfg.json
sha256sum cfg.json run.sh
```

Transmettre uniquement le rendu privé et run.sh au mécanisme de commande du laboratoire. Renseigner les variables KUBE_SYSTEM_UID, NS_UID (trg31-hc-a), JOURNAL_NS_UID (trg31-hc-u), NODE_UID et BOOT_ID depuis l'identité vérifiée de la cible. CFG_SHA256 doit être l'empreinte attendue de cfg.json. L'administrateur lit les deux namespaces, kube-system et le nœud, lit les Pods et leurs journaux, lance un sous-processus de marquage dans les trois Pods, crée ces Pods, lit et surveille les NetworkPolicy des deux namespaces et crée/retire uniquement la politique de contrôle en hc-a. Aucun nouveau droit n'est accordé. Le compte workload doit préexister des deux côtés.

```sh
bash run.sh cfg.json dry
bash run.sh cfg.json execute
```

Le retour de la seconde commande est une ligne base64 d'un tar privé sans gzip, plafonnée à 450 Kio encodés. Les groupes de relevés internes sont encodés en zlib et base64 par les sondes. Après archivage et authentification des deux copies par le lanceur, fournir au lecteur le SHA-256 commun du membre SHA256SUMS. Il accepte aussi le dossier extrait. Le manifeste ne remplace pas l'authentification externe de provenance. Seule la synthèse du lecteur est destinée à la diffusion.

```sh
python3 -I -B replay.py archive.tar --manifest-sha "$MANIFEST_SHA"
```

Les codes de sortie sont 0 pour OBSERVED, 1 pour FAILED et 3 pour INCONCLUSIVE. L'appel Python équivalent est la fonction check(files, trusted) avec un dictionnaire de noms de membres sans préfixe vers leur contenu binaire et l'empreinte du manifeste. Une erreur de validation y est propagée. Ne jamais substituer une valeur nulle à une pièce manquante.
