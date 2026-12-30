# AP203 · Mesure des écarts d'horloge pendant le pilote A-P2

Le 30 décembre 2026, reprise technique de [AP202](../runs/ap202-20261230/clock.json), `retry_of=ap202`. Une seule position `trg31-pilot-A-P2`, toujours hors des 144 unités comparatives. Conserver intégralement [AP201](../ap201/PROTOCOL.md) et [son avenant](../ap202/PROTOCOL.md). Aucun de ces deux essais n'a atteint le retrait. Une rupture d'observation, une signature non vérifiable ou une horloge insuffisamment bornée empêchent de conclure. Aucun échec scientifique valide ne donne droit à une reprise.

## Modification de la sonde de temps

Dans AP202, la mesure client–collecteur incluait résolution, ouverture TCP et traitement HTTP. Les extrêmes de douze intervalles donnent une intersection qui autorise encore un écart de +6,102296 ms. La cause exacte de cette imprécision n'est pas isolée. Conserver cette observation. Pour AP203, préparer chaque socket indépendante de la sonde /clock avant de prendre la borne gauche. Ensuite, horodater immédiatement avant l'envoi du GET et après la lecture intégrale de la réponse. Lire le triplet du serveur sans attendre la persistance simultanée d'un lot de données. Le serveur lit l'heure entre réception et émission. Aucune reconnexion implicite. Échec de connexion, réponse malformée, tronquée ou sonde manquante bloquent la mesure. Ne supprimer aucun des douze échanges. Aucun changement de la chronologie des requêtes scientifiques.

Conserver les douze intervalles [UTC serveur − UTC retour, UTC serveur − UTC départ], leur intersection non vide et les deux bornes dans [−5, +5] ms. Conserver la série préliminaire de 481 observations locales à 250 ms, celles de 601 observations en cours de mesure et les vérifications de décalage initiales, intermédiaires et finales. Aucun déplacement de T0 ou des seuils.

## Exécution

Même opérateur A et même port de données 8080. Source de test et objets dédiés à trg31-ap203 et au préfixe az-. Nouvelle racine de stockage et deux copies. Utiliser les huit flux et 320 créneaux par flux, la calibration avec anomalie volontaire au 81e échange, puis les 80 créneaux de récupération sur sockets neuves et le critère à 15 s du protocole parent. Réautorisation signée par la source. Une restauration des journaux seuls ne rétablit pas le trafic étudié. Ni T1, ni T2, ni attribution eBPF dans A.

Les deux qualifications indépendantes P5 peuvent partager cette session Azure uniquement en série. Les vingt-quatre Pods P5 inactifs doivent être installés avant AP203 dans deux namespaces dédiés. Chacun exécute seulement sleep et n'a aucun accès réseau. Enregistrer cette différence de charge de fond avec les tentatives antérieures. Aucun contrôleur P5 avant relecture des deux scellés AP203 et aucune écriture de P5 dans les données du pilote. Ne pas lancer le collecteur suivant si le délai de sécurité restant est insuffisant. La garde indépendante reste inchangée. Aucun résultat de qualification ne remplit une position principale.
