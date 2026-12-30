# Première observation de joignabilité HTTP IPv4 sur AKS

Ce contrôle technique mesure la joignabilité entre trois Pods sur TCP 8080. Il ne fait partie d'aucune campagne TRG. Les deux serveurs écoutent uniquement en IPv4. La cible et le témoin occupent un nœud, le client et le collecteur l'autre.

## Producteur

```python
traffic.server("target", pod_uid, emit)
traffic.server("witness", pod_uid, emit)
traffic.client(pod_uid, target_ip, target_uid, witness_ip, witness_uid, emit, duration_s=130)
```

Chaque appel s'exécute dans son propre processus. Le superviseur fournit les identités des Pods et les IPv4 privées validées au préalable, puis donne le départ au client. Les applications n'ont besoin d'aucun token ou droit Kubernetes. Le module n'interroge aucune API. À défaut de callback, les événements sont imprimés au format JSONL. L'entrée CLI est `python3 -I -B -S traffic.py target|witness|client`. Les variables sont `POD_UID`, et, pour le client, `TARGET_IP`, `TARGET_UID`, `WITNESS_IP`, `WITNESS_UID`, et éventuellement `DURATION_S` entre 110 et 300.

Le callback `emit(dict)` reçoit les événements dans l'ordre local. Il doit les placer rapidement dans une file bornée pour ne pas retarder la sonde. Une saturation ou un arrêt prématuré doit rester visible dans les preuves du collecteur. Le compteur `seq` commence à 1 par processus. La session aléatoire de 32 caractères hexadécimaux, le rôle et `uid_sha256` accompagnent chaque ligne. Les événements portent `mono_lo_ns`, `utc_ns`, `mono_hi_ns` dans cet ordre de lecture. Les sous-événements utilisent les mêmes champs. Les adresses, UID bruts et identifiants de connexion cloud sont exclus.

Chaque serveur produit `listening`, les paires `received` puis `responded`, et, le cas échéant, `connection_end`, `saturated` ou `server_end`. L'écoute s'arrête à 750 s, avec au plus une seconde supplémentaire pour joindre les tâches. La capacité est de 16 connexions simultanées par serveur. Seul un GET structuré vers `/shop` est accepté. Le corps JSON sans cache confirme le numéro, le rôle, l'UID haché, le flux et les références de session et de connexion.

Le client émet `planned`, puis quatre flux simultanés toutes les 250 ms. Le numéro = 4 × tick + rang, tick dès zéro, rang de 1 à 4 dans l'ordre `target_new`, `witness_new`, `target_keep`, `witness_keep`. Une tentative dispose de 180 ms pour connexion, émission et lecture. Aucun nouvel essai du même numéro. En cas d'échec, la session TCP est fermée et le prochain créneau peut ouvrir une nouvelle connexion. Le flux continue indépendamment des autres. Une ligne `sample` distingue le créneau prévu, le début effectif, la connexion, l'envoi, la réponse, la fin et le statut. Les champs non atteints restent absents. `fresh` désigne la tentative de nouvelle connexion, `client_conn` son numéro dans le flux, `server_conn` le numéro accepté côté serveur et `server_index` le rang sur ce socket.

À 30 secondes, `baseline_ready` exige les 120 premiers succès par flux, dont les cinq initiaux, sans rupture de session du processus distant ni lacune supérieure à 500 ms. En cas de `baseline_failed`, le superviseur ne doit pas agir. Le client observe jusqu'à `client_end` même si une connexion échoue. Le processus externe contrôle seul les deux changements de sélecteur. Prévoir au minimum 60 s entières après confirmation du premier, puis 15 s entières après confirmation du second.

## Relecture hors ligne

```python
summary = replay.assess(events, block, restore)
```

Le collecteur vérifie d'abord que le client et lui-même partagent nœud, boot et domaine monotone, puis contrôle séparément la qualification des horloges et la complétude du stockage. Le module ne déduit pas la comparabilité des horloges des seuls événements. Il ne compare jamais les horloges monotones des deux nœuds. Les preuves serveur sont rattachées au client par numéro, identité, session et connexion. Fournir tous les dictionnaires originaux émis depuis `listening`, sans doublons, et jusqu'à la vidange des réponses au terme du client. L'arrêt ultérieur des serveurs n'est pas nécessaire. Fournir les résultats complets de `Fence.block()` et `Fence.restore()` avec leurs neuf échanges respectifs.

Le résultat `trg.aks.first.replay/1` contient les fenêtres communes `window_ns`, la continuité du témoin, la récupération et les raisons de toute indétermination. Chaque `flows[flux]` sépare `baseline`, `blocked` et `recovery`. Les intervalles sont fermés à gauche, ouverts à droite. La référence s'arrête au début de la commande de blocage. Les 60 s observées commencent à sa fin confirmée, bornées par le début de la restauration. Les 15 s de récupération commencent à la fin confirmée de cette dernière. Une fenêtre tronquée entraîne une indétermination. Les créneaux planifiés, tentatives réelles, échanges entièrement contenus et fins chevauchantes sont dénombrés séparément. `counts` porte sur les échanges entièrement contenus.

`first_loss` distingue une perte du premier groupe de cinq timeouts consécutifs `first_five`. Chaque groupe inclut les numéros, son début et sa cinquième observation. Les bornes relatives emploient l'intervalle de l'appel PATCH, pas une heure supposée d'activation du noyau. `last_sent_success`, `last_success` et `responses_to_prior_attempts` distinguent l'envoi et la réponse. Une réponse tardive reste signalée et rend le verdict indéterminé. `baseline_connection`, `carried_attempts`, `carried_successes`, `new_sessions` et les comptes de connexions nouvelles ou existantes permettent d'isoler le comportement du TCP initial. Après perte du socket initial, les cinq timeouts peuvent appartenir à des connexions différentes. La récupération exige cinq succès consécutifs par flux. Les observations défavorables restent visibles même si un autre contrôle échoue.

- `observed_loss` indique cinq timeouts consécutifs sur les deux flux cible sans succès ultérieur dans la fenêtre, avec témoin continu et récupération.
- `reachable` indique une réponse cible encore visible qui empêche ce constat conjoint.
- `inconclusive` signale des preuves insuffisantes ou contradictoires, une fenêtre ou une cadence inadéquate, un problème de témoin ou une récupération non confirmée.

Le champ `causal` vaut toujours `not_established`. Aucune de ces observations ne prouve l'origine d'un rejet, l'activation d'une règle au niveau noyau, la fermeture active d'une connexion ou la réussite d'un scénario nominal.
