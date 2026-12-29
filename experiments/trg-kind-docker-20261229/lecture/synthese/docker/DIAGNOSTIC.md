# Interruption de Docker Desktop et horloge WSL

Le [reçu de l’intervention](../../export/docker/intervention.json) distingue la version proposée et la version observée. La branche 4.99.0 [annonce une correction des vidages de cache DNS sous WSL](https://docs.docker.com/desktop/release-notes/#4990). Cette note ne garantit aucune amplitude UTC.

Version proposée et signée par Docker Inc. — Desktop 4.103.0. Code de sortie du programme d’installation — indisponible, confirmation Windows en attente.

Le programme de mise à jour attend la confirmation administrateur. La dernière version présente est 4.82.0. Les services Docker sont arrêtés. La série OFF isole la période sans Docker. Aucune mesure avec 4.103.0 n’est disponible.

| Diagnostic | Desktop | Engine | Amplitude, ms | Variations > 1 ms | Associées à initd | Appels chronyd |
|---|---|---|---:|---:|---:|---:|
| D5 | 4.82.0.233772 | 29.6.1 | 11,482438 | 5 | 5 | 80 |
| OFF | arrêté | arrêté | 0,069922 | 0 | 0 | 76 |

![Dérive et sauts de temps](horloge.svg)

Chaque diagnostic couvre 160 secondes, avec 1 601 lectures ciblées à 100 ms. Pour chaque UTC, les bornes soustraient le temps monotone lu juste après puis juste avant. L’amplitude est le maximum des bornes hautes moins le minimum des bornes basses. [Les variations](sauts.csv) sont appariées à des appels réussis sans réutilisation. [Les appels](appels.csv) distinguent lectures, réglages progressifs et sauts. La proximité temporelle ne prouve pas une cause unique.

Chronyd a conservé PHC0 comme référence aux contrôles. Le service Ubuntu systemd-timesyncd est resté inactif et activé au démarrage. Sur ces fenêtres, la disparition des sauts quand Docker est arrêté renforce le lien avec initd. La charge du cluster change également. Le contraste ne permet ni d’isoler la fonction DNS ni de conclure sur la version proposée.

Les traces de diagnostic ont été retirées. Seule la [préqualification](../prequalification/sessions.csv) de 481 lectures à 250 ms pendant 120 s peut autoriser la collecte. Le contrôle de 5 ms s’applique aussi à chaque essai. Ces diagnostics ne comptent ni comme pilotes ni comme essais P2.

Valider l’élévation Windows, vérifier les versions installées, redémarrer les trois conteneurs d’origine et vérifier leurs identités. Mesurer ensuite D6 avant toute nouvelle préqualification.
