# Interruption de Docker Desktop et horloge WSL

Le [reçu de l’intervention](../../export/docker/intervention.json) distingue la version proposée et la version observée. La branche 4.99.0 [annonce une correction des vidages de cache DNS sous WSL](https://docs.docker.com/desktop/release-notes/#4990). Cette note ne garantit aucune amplitude UTC.

Le programme d’installation signé par Docker Inc. a renvoyé le code 0. Docker Desktop est passé de 4.82.0.233772 à 4.103.0.249122 et Engine de 29.6.1 à 29.10.2. L’attente d’élévation Windows consignée dans le reçu est antérieure à cette installation.

D5 précède l’arrêt de Docker. OFF couvre l’arrêt. D6 mesure l’horloge à chaud après redémarrage.

Docker Desktop 4.103.0.249122 et Engine 29.10.2 ont été observés après installation. Les trois conteneurs ont redémarré automatiquement. Deux adresses de nœuds ont été permutées. Leur attribution actuelle concorde dans Docker, Kubernetes et Cilium, y compris les agents. Les identifiants Docker, les ports, les volumes, les inventaires CRI, le contexte dédié, les UID protégés et le kubeconfig sont conservés.

| Diagnostic | Début UTC | Desktop | Engine | Amplitude, ms | Variations > 1 ms | Associées à initd | Appels chronyd |
|---|---|---|---|---:|---:|---:|---:|
| D5 | 2026-12-29 11:49:04 | 4.82.0.233772 | 29.6.1 | 11,482438 | 5 | 5 | 80 |
| OFF | 2026-12-29 12:05:37 | arrêté | arrêté | 0,069922 | 0 | 0 | 76 |
| D6 | 2026-12-29 13:15:27 | 4.103.0.249122 | 29.10.2 | 0,078216 | 0 | 0 | 80 |

![Dérive et sauts de temps](horloge.svg)

Chaque diagnostic couvre 160 secondes, avec 1 601 lectures ciblées à 100 ms. Pour chaque UTC, les bornes soustraient le temps monotone lu juste après puis juste avant. L’amplitude est le maximum des bornes hautes moins le minimum des bornes basses. [Les variations](sauts.csv) sont appariées à des appels réussis sans réutilisation. [Les appels](appels.csv) distinguent lectures, réglages progressifs et sauts. La proximité temporelle ne prouve pas une cause unique.

PHC0 est restée la référence sélectionnée par chronyd aux contrôles. Le service Ubuntu systemd-timesyncd est inactif, activé au démarrage. Sous la nouvelle version, aucun saut supérieur à 1 ms n’a été observé pendant D6. Le redémarrage accompagne la mise à jour. Ces mesures ne permettent pas d’isoler l’effet du correctif DNS ni de garantir une stabilité permanente.

D6 moins D5 vaut -11,404222 ms pour l’amplitude. D6 moins OFF vaut 0,008294 ms. Ces fenêtres successives ne permettent pas d’isoler l’effet de la mise à jour des autres changements de charge et de configuration.

## Conditions de reprise

Nombre de nœuds dont l’adresse IP a changé au redémarrage — 2 sur 3.
L’identité de la cible a été vérifiée. Le résultat de la préqualification reste indépendant de D6.

Les traces de diagnostic ont été retirées. Seule la [préqualification](../prequalification/sessions.csv) de 481 lectures à 250 ms pendant 120 s peut autoriser la collecte. Le contrôle de 5 ms s’applique aussi à chaque essai. Ces diagnostics ne comptent ni comme pilotes ni comme essais P2.

Consulter le registre des sessions pour la décision d’admission, puis le rejeu P2 pour l’attribution et la restauration. D6 ne compte pas comme pilote.
