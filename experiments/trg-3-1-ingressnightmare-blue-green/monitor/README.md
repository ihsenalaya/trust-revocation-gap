# Blue-Green · suivi opérationnel et lecture différée

Le [tableau Grafana](grafana/dashboards/trg31bg.json) rassemble 35 panneaux en cinq rubriques. Les [15 alertes](prometheus/rules.yml) accompagnent un [exemple Prometheus](prometheus/prometheus.yml). Les cinq documents utilisent JSON, également valide comme YAML. Aucun service de supervision n’a été déployé. Aucun chiffre d’efficacité Kubernetes ne figure dans ces modèles.

## Provenance des signaux

| Signal | Origine | Disponibilité |
|---|---|---|
| Santé, file, baux, paquets réels et hypothétiques, délai local | Endpoint HTTP 9090 `/metrics` de [l’agent](../enforcer/metrics.go) | Code disponible. Séries uniquement après déploiement et scrutation. |
| CPU, quotas, mémoire, débit | Endpoint kubelet HTTPS `/metrics/cadvisor` | Dépend du kubelet, des permissions et de l’exposition des séries de limites. |
| Acquittements de l’ancre, admissions, rapprochements T1–T2 | Fichiers stdout du [contrôleur](../control/controller.go), du [garde](../control/guard.go) et des agents | Lecteur passif fourni. En attente d’un lot Kubernetes recevable. |
| Requêtes HTTPS, témoins, délais et ressources par processus | Rapports du [banc local](../traffic/README.md) | Lecture hors ligne optionnelle, séparée des séries Kubernetes. |
| T0→T4, cinq refus consécutifs, succès interdits, stabilité de Green, disparition Linux | Chronologie complète et sondes indépendantes | Aucune série déduite des compteurs seuls. Ces preuves doivent être fournies par le vérificateur de l’essai. |

Le contrôleur, le garde, le proxy et le backend ne proposent pas ici de route Prometheus dédiée. La configuration ne suppose aucun port de supervision de leur part. En particulier, aucune ouverture du port 10254 de Blue n’est nécessaire.

## Construire les fichiers sans session réseau

Depuis la racine publique, les commandes suivantes lisent des fichiers locaux et exigent une destination neuve. La seconde commande est réservée à de futures traces authentifiées et contrôlées en amont.

```sh
python3 -I -B -S monitor/collect.py local runs "$OUT/trg31-local.prom"
python3 -I -B -S monitor/collect.py cluster "$LOT" "$OUT/trg31-cluster.prom"
python3 -I -B -S monitor/test_monitor.py
```

- Le mode `local` lit les répertoires `local-*`, chacun avec `quality.json`, `results/summary.json`, `results/requests.csv` et `results/costs.csv`. Il contrôle le périmètre, le reçu externe déclaré et le verdict, recoupe les dénominateurs et recalcule les percentiles des succès depuis l’échéance planifiée. Les clés des graphiques n’incluent ni run, ni UID, ni IP. Une condition peut manquer. Sa série reste absente. Le mode fault conserve la requête volontairement en défaut. Le contrôle complémentaire reste distinct du verdict initial. Le lecteur ne remplace ni le scellement ni le rejeu indépendant du trafic.
- Le mode `cluster` accepte un seul essai dans un dossier avec `controller.jsonl`, `guard.jsonl` et un `agent-*.jsonl` par flux complet de nœud. Utiliser uniquement les événements natifs JSON sur stdout, sans préfixes, sans mélange de journaux et avec LF. Les flux du contrôleur et du garde doivent partager le run et le bras. Les sessions et séquences locales doivent être continues. Les lignes `withdrawal` doivent correspondre à un acquittement par génération, UID, resourceVersion, image et bras. Le calcul du pire intervalle local T1–T2 exige le rapprochement de tous les UID Blue observés. Il accepte au plus une ancre de retrait acquittée par phase. Les séries manquantes ne sont pas remplacées par zéro. Ce dénominateur ne prouve ni l’exhaustivité de l’inventaire réel ni celle de la capture. L’intervalle d’écriture T0 est mesuré dans le processus du contrôleur. T1 et T2 proviennent uniquement du processus agent. Aucune soustraction de deux horloges distantes.
- Une erreur de cohérence ou d’écriture retourne le code 2. Déposer les sorties valides seulement, par renommage atomique dans un répertoire réservé au collecteur textfile de node_exporter. Les deux noms attendus sont `trg31-local.prom` et `trg31-cluster.prom`. Une exposition répétée du même fichier ne constitue pas un nouvel essai. L’âge affiché date le fichier. L’adaptateur ne contacte aucun service et ne modifie aucun journal.

## Provisionnement proposé

1. Installer la [source de données](grafana/provisioning/datasources/trg31bg.yaml) et le [fournisseur de tableaux](grafana/provisioning/dashboards/trg31bg.yaml) sous les répertoires correspondants de `/etc/grafana/provisioning`. Monter le seul dossier `grafana/dashboards` en lecture seule sous `/var/lib/grafana/dashboards/trg31bg`. Isoler le service interne `prometheus:9090` et restreindre les lecteurs. Garder les noms de cibles, adresses et journaux opérationnels dans le périmètre privé.
2. La découverte des Pods est limitée au namespace `trg31-bg-system`, au label `app=agent` et aux Pods Running, IPv4. Le collecteur emploie une identité distincte autorisée à suivre les Pods dans ce seul namespace. Restreindre l’accès HTTP 9090 à ce collecteur. Contrôler séparément le nombre de DaemonSet Pods attendus par nœud. La règle d’absence totale ne détecte pas nécessairement un nœud omis.
3. Les cibles réservées `.invalid` pour le kubelet et les fichiers sont des paramètres à adapter après autorisation. Employer les CA appropriées, des noms couverts par les certificats et des autorisations minimales pour `nodes/metrics` sur les seuls workers désignés. Retirer les tâches facultatives si le périmètre ne les permet pas. Le filtrage cAdvisor à l’ingestion retient `trg31-bg` et `trg31-bg-system`. La réponse brute peut contenir des mesures d’autres Pods. Aucune permission de proxy de nœud n’est prévue.
4. Les services de collecte ne sont pas inclus dans le banc de charge. La scrutation de l’agent et les règles sont espacées de 5 s, cAdvisor et les fichiers de 15 s. Le seuil de bail de 3 s peut être franchi entre deux lectures. Ces alertes ne sont ni un verrou de sûreté ni un déclencheur du retrait à 1 ou 3 s. Les seuils de 90 % sur 2 minutes et d’une heure pour les fichiers sont des exemples à dimensionner. Aucun Alertmanager ni destinataire n’est configuré.

## Interprétation et vérification

- Dans les séries `trg31_bg_packets_total`, R passe également les paquets classés `would_drop`. E compte ses rejets réels dans `dropped`. `passed` désigne ceux qui satisfont le filtre. Les alertes HookPass et IsolationPass signalent une incohérence de classification interne. Elles ne détectent pas un paquet qui n’aurait jamais traversé les hooks. Le délai instantané correspond à la dernière réception locale suivie d’une mise à jour. Pour l’analyse, utiliser les traces complètes.
- Les ratios CPU et mémoire prennent respectivement pour dénominateurs le quota divisé par la période et le plafond mémoire en octets. Vérifier la représentation des valeurs illimitées. Les limites absentes ou non positives laissent le ratio vide. Les débits cAdvisor additionnent les interfaces par Pod. Ils ne donnent aucune identité de flux.
- Les séries `trg31_bg_loop_*` ont pour portée la boucle locale. La disponibilité principale divise les succès par les appels planifiés new et keep. Les témoins et flux longs nécessitent une lecture distincte. Les percentiles sont empiriques et conditionnés aux succès. Les coûts CPU sont des secondes cumulées par processus et les pics résidents ne sont pas nécessairement simultanés.
- [generate.py](generate.py) régénère les documents sur une copie de travail. Neuf tests standard Python contrôlent la disposition, les métriques et la portée des tâches, les rapprochements synthétiques et le refus de duplications ou d’incohérences. Aucun test de serveur ni analyse syntaxique complète de PromQL. Avant usage réel, vérifier le rendu avec les versions retenues et les commandes `promtool check rules prometheus/rules.yml` et `promtool check config prometheus/prometheus.yml` depuis ce dossier dans l’environnement disposant des certificats nécessaires.

Références de configuration pour [Prometheus](https://prometheus.io/docs/prometheus/latest/configuration/configuration/), [Grafana](https://grafana.com/docs/grafana/latest/administration/provisioning/), [l’autorisation kubelet](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/) et [le collecteur textfile](https://github.com/prometheus/node_exporter#textfile-collector).
