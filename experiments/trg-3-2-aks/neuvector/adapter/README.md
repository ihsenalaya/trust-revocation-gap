# Qualification locale de l’adaptateur NeuVector

Aucun résultat expérimental ni commande de déploiement dans ce dossier. Le protocole visé est [HTTP](../HTTP.md). L’adaptateur de décision est [adapter.py](../adapter.py).

## Ce que demande réellement le chart

Depuis le dossier `neuvector`, avec Python, PyYAML, cryptography et Helm disponibles, exécuter les vérifications hors ligne.

```sh
python3 -B adapter/offline.py "$NVCHART/core-2.12.0.tgz"
python3 -B adapter/test_probe.py
```

Le script compare deux rendus locaux du chart core 2.12.0 de NeuVector 5.7.0. Il vérifie d’abord le SHA-256 de l’archive. La simulation de rendu utilise les API de Kubernetes 1.35.0 et ne consulte aucun cluster. Elle ne publie ni les manifests ni les secrets. Le second rendu sert uniquement à rechercher les permissions résiduelles.

| Rendu local | ClusterRole | ClusterRoleBinding | CRD | Enforcer |
| --- | ---: | ---: | ---: | --- |
| Un contrôleur, sans manager, adaptateur de registre, scanner ni updater, comptes séparés | 12 | 13 | 9 | privilégié, hostPID |
| Même rendu avec rbac et webhooks CRD désactivés | 8 | 9 | 0 | privilégié, hostPID |

Le premier demande entre autres `update` sur les nœuds, Pods, Services et namespaces ainsi que des écritures sur les configurations d’admission. Le second conserve des privilèges cluster de gestion des CRD et des ressources NeuVector via `core/templates/crd-role-least.yaml`. Les nombres concernent les objets rendus et ne renseignent pas les permissions effectives d’une installation existante. Aucune des deux configurations ne se réduit à une autorisation d’écrire dans les deux namespaces HTTP. L’installation d’un nouvel Enforcer affecte le nœud entier. Ne déduire aucune autorisation de déploiement de cette recette.

### Certificat du Service de contrôle

Le certificat auto-signé créé par `core/templates/controller-secret.yaml` contient le seul nom DNS `neuvector`. Le transport du pont attend `neuvector-svc-controller-api.neuvector.svc` et maintient la vérification TLS. Le rendu d’essai configure `controller.apisvc.type=ClusterIP`, `autoGenerateCert=false`, `controller.certificate.secret=nv32-api-tls`, `controller.certificate.keyFile=tls.key` et `controller.certificate.pemFile=tls.crt`. Il vérifie les montages en lecture seule et le port TCP 10443. La présence d’un certificat valide avec le SAN exact et sa chaîne de confiance doit être vérifiée séparément dans l’environnement autorisé. Seul le contrôleur reçoit la clé TLS. Le pont reçoit l’autorité publique et sa propre clé d’API temporaire, hors des paramètres de commande et des journaux.

## Lecture sur une installation existante

Importer `probe.py` dans le coordinateur privé habilité. Fournir l'identifiant du bras HTTP, le réglage de confiance de backend C, l’UID de la cible, la lecture directe des ressources par `adapter.LiveReader`, une fonction d’inventaire récent conforme à [readiness.py](../readiness.py), les deux nœuds, les digests approuvés et les deux chemins privés montés en lecture seule.

```python
out = probe.mounted(run, cfg, uid, observe, inventory, nodes, images, ca_file, key_file)
```

La réservation exclusive et les identités de campagne proviennent du coordinateur. Le résolveur de `LiveReader` doit fournir le premier grant signé pour l’intention `grant`. Cette lecture se fait avant les mesures. Un renouvellement concurrent, un propriétaire ambigu, une identité divergente, une quarantaine existante ou une synchronisation incomplète empêche la qualification. Les sept tests de cette recette exercent ces chemins en mémoire, sans réseau.

Le pont conserve l’[API REST officielle](https://documentation.suse.com/cloudnative/security/latest/en/automation.html). Son [contrat v1](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/api/apis.go#L867-L937) est présent dans la version épinglée. Les trois appels GET portent sur le conteneur applicatif, son parent réseau indiqué par `share_ns_with`, puis la configuration du parent. Ces appels exigent `PERM_WORKLOAD_BASIC` dans le [contrôle d’accès 5.7.0](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/access/access.go#L762-L769). Le contrôle préalable vérifie `cap_quarantine`, l’identité de l’Enforcer et la concordance des objets avant et après lecture. Il ne teste aucune écriture.

Pour un retrait effectivement autorisé par le coordinateur et le journal signé, seul `Bridge.apply` du pont préexistant peut demander le [PATCH de quarantaine sur le parent](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/rest/workload.go#L465-L554). L’autorisation relève de [PERMS_RUNTIME_POLICIES](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/access/access.go#L1039-L1045). Restreindre l’accès au domaine dédié et, si nécessaire, à un relais imposant le parent et le champ précis. Aucun jeton sur les applications. Le contrôle utilise une quarantaine du domaine réseau du Pod. HTTP sert à en observer l’effet. Il n’y a aucune règle L7 de sélection des requêtes HTTP.

## Exclusivité à établir avant la première paire

Le contrôleur de référence exécute `c.network` même lorsque `TRG31_CILIUM=0`. La comparaison exige un chemin de décision commun sans cette seconde politique, avec refus des écritures de NetworkPolicy pour cette variante. Le backend TRG doit prouver l’attachement et l’état du filtre local. Le backend NeuVector doit démontrer l’absence d’attachement TRG. Conserver les protections CNI communes et vérifier l’absence de refus concurrent sur les témoins et la cible. Les observations à 500 ms et la preuve de réservation exclusive sont complémentaires. Un état `quarantined` de l’API sans preuve HTTP, télémétrie et restauration ne qualifie aucun bras.
