# C21 – synchronisation de la carte et du permis

| Population | Exécutions incohérentes / exécutions | Portée |
|---|---:|---|
| [C21 original](../../reauth21/audit/LAG21.md) | 90 / 2 136 (4,21 %) | Pilote intégré, 23 renouvellements concernés |
| [Contrôle corrigé sur AKS](proof/result.json) | 0 / 2 130 | 2 136 opérations proposées dont 6 refusées avant exécution |

## Cause et correction

En C21, `q.replace` remplaçait la carte avant la signature, la persistance du rapport puis le renommage du permis. L’émetteur et le destinataire pouvaient lire le même ancien permis encore valide après le changement de génération dans le noyau. La relecture des preuves C21 confirme 28 départs avant la mise à jour et 62 après. Les 90 vérifications ont suivi la borne haute de mise à jour de 0,143 à 13,173 ms. Il s’agit de renouvellements entre deux générations autorisées.

[Le correctif Go](../stage.py) place un verrou exclusif sur le répertoire partagé avant le changement de carte pour une autorisation, jusqu’à publication durable du permis. Il recontrôle le contexte et les échéances après la prise du verrou. [Le lecteur](../gate.py) tient un verrou partagé pendant la vérification et l’incrément du compteur. Un [verrou OFD](../publication23.go) sur le fichier signé indique que le producteur détient encore ce permis. Le changement de génération retire ce marqueur avant la mise à jour. La mort du producteur ferme le descripteur. Un retrait ne patiente pas pour obtenir le verrou avant de fermer l’accès. Les lecteurs doivent monter le répertoire complet en lecture seule et partager l’inode avec l’unique producteur. Agent et lecteurs doivent être corrigés ensemble.

Les attentes bornées à 10 ms pour le producteur et 25 ms pour les lecteurs provoquent un refus en cas d’échec. La fraîcheur reste à 180 ms. Aucun bail prolongé, aucun rejeu automatique.

## Validation unique sur le nœud A

Le [Pod](proof/pod.json) a exécuté deux conteneurs de la même image, sans accès au système de fichiers hôte ni jeton Kubernetes. [Le pilote de test](extract.py) extrait du module corrigé les fonctions de production `apply`, `replace`, `stopGrant`, `write23` et le verrou. Il emploie une vraie carte Linux eBPF HASH de 464 octets par entrée, non épinglée, remplacée et relue à chaque transition. Le [producteur de test](writer.go) signe les permis avec une clé Ed25519 éphémère, des identités de test et le boot local. Les marqueurs publics signés encadrent la mise à jour, la relecture et la publication. La clé publique émise sur place permet de vérifier les signatures, sans constituer une attestation indépendante de la machine.

Le [lecteur](reader.py) utilise les méthodes de production `Operations.issue` et `consume`, avec quatre flux TCP en boucle locale, deux sens et connexions neuves et persistantes. Chaque flux propose 534 opérations toutes les 250 ms. Sur 31 renouvellements espacés de 4 s, le producteur impose un délai de test de 8 ms après relecture de carte pour solliciter la course. Les horodatages mesurés montrent que 42 opérations ont recoupé cet intervalle sur 12 transitions. Parmi elles, 12 ont démarré à l’intérieur de cet intervalle sur 6 transitions. Le champ `issued_in_challenge_window` compte ces départs avant la lecture du permis.

Les [compteurs applicatifs](proof/operations.csv) ont progressé 2 130 fois. Six opérations en vol ont été rejetées pour génération obsolète, trois par type de connexion. Il reste donc un coût de disponibilité. Hors de ce dénominateur, les deux anciens tickets présentés lors du contrôle de génération et les deux tentatives après retrait ont été refusés. Aucun redémarrage. [Pod supprimé et absence vérifiée](proof/cleanup.json).

Ce contrôle cible la cohérence carte–permis. Il ne rejoue pas le contrôleur, le journal de production ou les hooks de filtrage réseau. Il ne mesure pas l’effet causal sur le taux global d’échec du pilote complet. Les effectifs avant et après diffèrent. Aucune conclusion de risque nul ou de continuité parfaite.

## Relecture

Depuis ce dossier, avec Python et cryptography, vérifier [les empreintes](proof/SHA256SUMS), les [bornes de carte](proof/writer.log) et les compteurs. Le calcul vérifie les identifiants des quatre flux, les générations et les empreintes des permis, l’ordre des écritures, chaque incrément et la fenêtre de fraîcheur. Une exécution à cheval sur une mise à jour incertaine empêche la validation.

```sh
(cd proof && sha256sum --quiet -c SHA256SUMS)
python3 -IB replay.py
(cd ../../reauth21/audit && python3 -IB lag21.py)
```

Pour reconstruire depuis un contexte agent C21 neuf de [build_roles.py](../../reauth21/build_roles.py), utiliser Linux amd64, Go 1.27.5, les dépendances épinglées en cache et une destination absolue inexistante. Le build vérifie aussi le module complet, les tests Go, go vet et la mort du producteur sous Linux. Les quatre entrées de construction de l’image ont été reproduites à l’octet près.

```sh
bash build.sh "$CONTEXTE_C21/agent" "$SORTIE"
python3 -IB pod.py "$NOEUD_A" "$IMAGE_PAR_DIGEST" "$NOM_TEST"
```

Le rendu Kubernetes est limité au test. Les deux fichiers bruts exportables sont les journaux des conteneurs reader et writer. L’empreinte de l’archive privée figure dans le reçu du Pod. Les identifiants réels sont exclus du dépôt.
