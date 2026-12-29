# Vérification HTTPS du contrôle couplé

Cette expérience utilise le générateur et les relais TLS locaux avec commandes externes. Le lien avec le pilote Go porte sur des écritures de commandes et leurs accusés. Le serveur applicatif est commun aux deux couleurs. Aucun contrôleur ingress-nginx réel, Service Kubernetes ou mécanisme de rejet eBPF ne peut être qualifié par cette seule mesure. Elle reste hors du dénominateur des essais de terrain.

## Rejeu public

Depuis la racine publique, utiliser Python standard sans réseau.

```sh
python3 -I -B -S bridge/https/replay.py
```

L’option `--dest DOSSIER_NEUF` conserve une copie des résultats reproduits. Le code de sortie vérifie la reproductibilité, y compris d’un verdict défavorable. Le script contrôle le gel du banc initial puis l’inventaire SHA256SUMS de ce dossier. Il décompresse les six journaux dans un répertoire temporaire, exécute le vérifieur indépendant gelé et compare les quatre fichiers de résultats et quality.json à l’octet près. Aucune commande HTTP ni action sur une ressource n’est exécutée.

## Portée de la projection

Les événements synthétiques dans raw/ sont des projections. L’identifiant d’essai et les ports éphémères ont été remplacés par des alias stables. Une translation commune de l’origine UTC retire l’heure civile des journaux, sans modifier l’étendue des décalages d’horloge. Les champs utc projetés ne sont pas des dates calendaires. Les horodatages monotones restent inchangés pour le rapprochement avec le processus de commande sur le même hôte. Les chaînes de hachage et pins.json sont recalculés pour la projection, sans publication des pièces privées. L’exporteur a comparé les statuts, compteurs, contenus, délais, événements du flux long et coûts d’origine et projetés. Le poids en octets des journaux peut varier et les poids d’origine figurent dans receipt.json. Les empreintes servent à vérifier la conservation et le rapprochement, elles ne remplacent pas une signature de provenance.

## Lecture des résultats

* `quality.json.run_sha256` est le SHA-256 de l’identifiant ASCII d’origine. `pins_sha256` engage l’inventaire de collecte privé et `projection_sha256` l’inventaire public.
* `quality.json.start_ns`, `switch_ns` et les valeurs de `commands` sont des nanosecondes monotones absolues. Les champs temporels de results/requests.csv, hors délais, sont relatifs à start_ns.
* L’accusé de changement de couleur est distinct de T0. Si le reçu du processus de commande expose `t0.lo` et `t0.hi`, le rejeu affiche pour chaque jalon la différence entre le temps de son accusé et chaque borne de T0. Il s’agit d’un intervalle et non d’un délai de politique noyau.
* Les contrôles de départ à 50 ms sont appliqués à la distribution au générateur et à l’émission HTTP après connexion. Les mesures d’acheminement utilisent le choix effectif du répartiteur. Une réponse terminée après commutation peut provenir d’un flux admis sur Blue auparavant.
