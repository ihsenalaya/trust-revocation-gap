# Couplage logiciel BG, hors matrice

Une tentative unique après gel de cette notice, du pilote et des composants appelés. Pas de relance conditionnée au résultat. Les erreurs, retards et interruptions restent consignés. Avant lancement, contrôler sur boucle locale la disponibilité des quatre ports du banc et prendre le verrou du pilote. Répertoire privé neuf, nouvelle clé de signature d’autorisation en mémoire et nouveau certificat privé de test.

L’API Kubernetes 1.29.0 et etcd éphémères se limitent à la boucle locale. Aucun nœud, aucun Pod créé et aucune image exécutée. Le test emploie les fixtures et les digests d’index de TestLoopbackBG, un client direct et une AdmissionReview TLS locale, avec le code du bras E. Les requêtes d’admission utilisent des spécifications synthétiques. Le refus de Blue doit avoir pour motif l’autorisation. Green doit être admis. Le statut ATA et le canal doivent concorder avec les ancres relues. La clé Ed25519 signe une autorisation contrôlée. Les signatures OCI ne sont pas revérifiées dans cet essai.

Le générateur et les relais du banc HTTPS local sont exécutés sans modification en mode external switch. Le début est le start_ns du générateur sur CLOCK_MONOTONIC, commun aux mesures du pilote Linux. Les quatre ports fixes sont réservés au banc de test. L’identifiant aléatoire du banc lie la portée signée. Le flux L000 démarre à +26 s et doit se conclure sur Blue vers +38 s avec 49 battements. L’analyse applicative est assurée par le vérificateur de trafic.

| Échéance depuis le début du banc | Condition avant action |
|---|---|
| Avant puis 0, 4, …, 28 s | Autorisation prepare renouvelée par nouvelle signature. Admission des deux couleurs avant la charge. |
| 30 s | Publication drain. T0 est encadré par les deux relevés de l’écriture de l’ancre Blue REVOKED acquittée. Relecture des deux couleurs et refus A, admission B avant commande 1 revoke. |
| 33 s | Réévaluation des deux couleurs avec garde avant commande 2 switch. |
| 34 s | Nouvelle signature drain pour Green, sans extension des bornes Blue. |
| 39 s | Vérifier le résultat complet L000 et publier full avant l’échéance absolue de drainage. Recontrôler les deux couleurs. |
| 45 s | Vérifier full et Green avant commande 3 retire, jalon technique du proxy. |
| 43, 47, …, 107 s | Renouveler Green en full à intervalle de 4 s. Vérifier la décision jusqu’à la fin des 110 s. |

Les commandes 1, 2 et 3 doivent être reçues dans cet ordre sur le proxy avec acquittement dans [échéance, échéance + 1 s[. Une preuve absente ou incohérente interdit de conclure à une exécution conforme. Le verdict HTTPS demeure distinct du verdict de couplage. Ce contrôle ne qualifie ni ingress-nginx, ni l’effectivité d’une isolation réseau, ni un cluster, ni une transition de Pod.
