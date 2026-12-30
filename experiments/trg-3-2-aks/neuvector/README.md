# Comparaison AKS de TRG 3.2 avec NeuVector

**Plan courant.** [Avenant HTTP](HTTP.md) et [ordre des 16 bras](http_plan.json). Six paires avec retrait, deux paires sans retrait, 60 s à 250 ms par flux. Les deux moteurs sont exclusifs. Aucune acquisition dans ce dossier.

## Proposition antérieure TCP

Le texte qui suit documente la proposition initiale. Elle reste disponible pour la traçabilité. Les mesures HTTP ont leur propre lecteur et leurs propres identifiants.

**État du lot** — préparation hors ligne. Aucune mesure, aucun déploiement, aucune modification du réseau. Les 16 positions restent à exécuter. Le plan antérieur de comparaison n’a pas été retrouvé dans les chemins des 15 têtes Git distantes consultées ni dans les documents disponibles. Cette recherche ne couvre pas le contenu de tous les anciens commits. [Le plan proposé](plan.json) conserve 16 essais au total. Il faut le comparer à tout original retrouvé et faire valider les écarts avant acquisition.

## Sélection proposée

Une paire comporte un bras TRG 3.2 et un bras NeuVector. Dans une paire, conserver le même cluster, les mêmes nœuds, le même digest applicatif Linux, les mêmes sondes et la même séquence de décisions. Les UID, signatures et numéros de version sont propres à chaque instance. Les deux bras ne tournent jamais ensemble. Cible dans `trg31-hc-a`, client et témoin dans `trg31-hc-u`. La cible et le témoin occupent le même nœud. Les nœuds 0 et 1 doivent être fixés par le coordinateur avant la première paire.

| Paire | Position du client par rapport à la cible | Nœud cible | Premier bras |
| --- | --- | --- | --- |
| 1 | même nœud | 0 | TRG 3.2 |
| 2 | autre nœud | 1 | NeuVector |
| 3 | autre nœud | 0 | TRG 3.2 |
| 4 | même nœud | 1 | NeuVector |
| 5 | même nœud | 1 | TRG 3.2 |
| 6 | autre nœud | 0 | NeuVector |
| 7 | autre nœud | 1 | TRG 3.2 |
| 8 | même nœud | 0 | NeuVector |

Les identifiants vont de `nv32-01-1` à `nv32-08-2`. Une paire correspond à l’unité de comparaison. Les créneaux, connexions et paquets sont des mesures répétées. Avec deux paires par combinaison de placement et nœud cible, les écarts restent descriptifs. Aucun résultat de ce lot ne rejoint les dénominateurs de 3.1.

Le SHA-256 du plan canonique compact, sans LF final, est `7c8c6bdc29769a72f96e5c4a59902abcf61ae673ea18166de3d3960f98ed0990`. L’exploitant doit figer en plus les empreintes des programmes, les images réellement exécutées, la version de NeuVector, les identités Kubernetes, les clés publiques et l’autorisation. Le JSON proposé ne contient aucune identité de production.

## Ce qui empêche un essai aujourd’hui

La lecture des DaemonSets du namespace NeuVector a été refusée à l’identité de campagne et la découverte d’API n’a pas montré de groupe `neuvector.com`. Le refus empêche d’attester la présence des Enforcers. Il ne prouve ni présence ni absence. La quarantaine retenue utilise [l’API HTTPS de NeuVector](https://documentation.suse.com/cloudnative/security/latest/en/automation.html). Les seules CRD ne suffiraient pas à la vérifier. Aucun accès hôte, aucune installation, aucun rôle d’administration et aucun appel distant ne font partie de ce lot.

Avant toute action, recueillir les éléments suivants auprès d’un opérateur habilité.

1. Un inventaire récent, horodaté et scellé d’un DaemonSet prêt sur les deux nœuds, des Pods Enforcer et contrôleur, du Service API et de ses EndpointSlices, avec leurs UID et digests. Le lecteur a besoin de `get` sur ces objets nommés du namespace `neuvector`. Les noms dynamiques peuvent être remis par l’administrateur avec leurs objets. Aucun droit global de liste n’est requis par ce code. La [définition du Service](https://github.com/neuvector/neuvector-helm/blob/master/charts/core/templates/controller-service.yaml#L23-L53) dépend de `controller.apisvc.type`. L’adaptateur impose un Service interne `ClusterIP` nommé `neuvector-svc-controller-api`, HTTPS 10443 et certificat valide pour son DNS. Le Service de coordination sans adresse de cluster ne suffit pas.
2. Une clé d’API temporaire limitée au domaine cible. Les [lectures](https://github.com/neuvector/neuvector/blob/main/controller/access/access.go#L762-L768) nécessitent `PERM_WORKLOAD_BASIC`. Le [PATCH](https://github.com/neuvector/neuvector/blob/main/controller/access/access.go#L1040-L1042) relève de `PERMS_RUNTIME_POLICIES`. Vérifier le périmètre réellement accordé. Si la clé autorise des changements sur des tiers, exiger un relais d’autorisation qui impose les seuls UID et opérations de l’essai ou renoncer. Le code ne demande que les GET d’un conteneur et de son parent, le GET de la configuration du parent et le PATCH de son seul booléen `quarantine`. Le [contrôleur](https://github.com/neuvector/neuvector/blob/main/controller/rest/workload.go#L492-L547) refuse la mise en quarantaine de l’enfant. Monter la CA privée et la valeur de l’[en-tête X-Auth-Apikey](https://github.com/neuvector/neuvector/blob/main/controller/rest/auth.go#L586-L593) en lecture seule. Pas de clé dans les traces ou les arguments.
3. Pour `LiveReader`, fournir un client authentifié en lecture directe, sans cache. Dans `trg31-hc-a`, limiter `get` aux noms de Pod, ReplicaSet, Deployment, ArtifactTrustAssessment et ConfigMap `trg31-anchor` de ce bras. Dans le namespace de journal, autoriser `get` sur la seule ConfigMap externe. Le coordinateur fournit les UID de cluster et namespace authentifiés, les noms et la preuve de réservation exclusive. Le coordinateur de sondes lit aussi les Pods client et témoin pour leurs identités, ressources et journaux. Les trois applications ne reçoivent aucun droit de gestion, jeton Kubernetes ni clé. La collecte CPU/RSS nécessite un lecteur de processus autorisé et déjà installé ou une télémétrie de chaque processus.
4. Le coordinateur de campagne doit disposer séparément du mécanisme de création et de recréation de la cible d’essai, de la source signée et d’un contrôle exclusif du moteur actif. Aucune création, suppression, modification d’admission ou action Kubernetes en écriture n’est effectuée ici. Si l’admission bloque la recréation sous révocation, conserver le refus et arrêter cette comparaison. Il n’existe alors ni demande TCP vers le nouvel UID, ni temps de reprise à imputer. Une implémentation du blocage avant démarrage relève d’une expérience différente.

### Cohabitation Cilium

[SUSE Security 5.7](https://documentation.suse.com/cloudnative/security/latest/en/requirements.html) référence AKS et Cilium, ainsi qu’un Enforcer par nœud protégé. Cela ne qualifie pas la combinaison exacte du noyau, de containerd, de la version de [l’Azure CNI géré par Cilium](https://learn.microsoft.com/en-us/azure/aks/azure-cni-powered-by-cilium) et du mode de capture de ce cluster. Avant les 16 bras, vérifier sur cibles dédiées l’absence d’interception concurrente, la capacité `cap_quarantine`, la continuité des témoins, le suivi des deux directions et la disponibilité des journaux hors du chemin TCP bloqué. Exclure les Pods en réseau hôte et les politiques préexistantes pouvant isoler la cible. Conserver intact le CNI géré et relever les versions. Un moteur passif commun reste présent pendant les deux bras, son coût de fond doit rester identifiable.

Le chemin le moins intrusif est un service existant et qualifié. La passerelle Python n’emploie aucun `hostPath`, socket CRI, accès PID hôte ou capacité réseau particulière. Pour une installation absente, le [chart officiel](https://github.com/neuvector/neuvector-helm/blob/master/charts/core/templates/enforcer-daemonset.yaml#L61-L94) emploie `hostPID` et une [configuration privilégiée par défaut](https://github.com/neuvector/neuvector-helm/blob/master/charts/core/values.yaml#L336-L370). L’option `leastPrivilege` sépare les comptes Kubernetes. En 5.7, les [volumes du DaemonSet](https://github.com/neuvector/neuvector-helm/blob/master/charts/core/templates/enforcer-daemonset.yaml#L119-L201) montent encore `/lib/modules` en lecture seule et `/var/nv_debug` en écriture. Les montages explicites de `/proc`, des cgroups et du socket de runtime sont conditionnels aux anciens tags ou au choix d’un chemin de runtime particulier. Un socket monté en lecture seule peut néanmoins permettre des requêtes mutantes. Le [profil Kubernetes recommandé par SUSE](https://documentation.suse.com/cloudnative/security/latest/en/kubernetes.html) demande des permissions hôte distinctes. Les exemples sans mode privilégié pour d’autres orchestrateurs ne valident pas un profil restreint compatible AKS. Une installation requiert une décision administrative séparée.

## Protocole et interprétation

Réutiliser les [sondes TCP 3.1](../../trg-3-1-ebpf-enforcement/lecture/verifier/probe.py) avec l’image commune par digest et les trois identités vérifiées. Garder leur plan de 80 s, IPv4 direct sur 8080, huit flux sur la cible et le témoin, deux directions, sockets neuves et persistantes. Chaque flux a 320 tentatives espacées de 250 ms, tolérance 50 ms, délai 180 ms. Une connexion persistante perdue reste fermée. Les traces restent accessibles par un collecteur indépendant du réseau applicatif testé.

* Le retrait signé est demandé à +10 s. Le temps de décision T0 correspond au premier marqueur `trg31_decision` REVOKED suivi du CAS signé concordant. Le rejeu expose séparément le délai depuis la demande et le délai depuis T0, le premier refus explicite, la première perte, le début et la confirmation de la série stable. Un succès postérieur dépend de l’émission effective après T0. Les réponses d’anciennes demandes restent distinguées. Les émissions à ±5 ms sont comptées comme ambiguës.
* Chaque flux cible doit avoir au moins cinq succès en amont. Pour une perte stable, le [lecteur 3.1](../../trg-3-1-ebpf-enforcement/lecture/verifier/verify.py#L485-L503) exige au moins cinq refus sur une seconde entière. Sur une connexion persistante, il faut une émission puis un délai dépassé sans réception. Un créneau fermé, une remise à zéro ou une simple réponse de l’API ne prouvent aucun filtrage. Une reprise du trafic après un intervalle de perte est conservée. La date d’effet commune est le maximum des quatre débuts stables si ces pertes se maintiennent. L’incertitude d’horloge est distincte de la discrétisation des sondes. Le verdict `observed` décrit les observations applicatives. Il ne donne aucune attribution causale d’un paquet à une règle du noyau.
* Après la première fenêtre, remplacer le **Pod seul**, garder l’ATA et le Deployment et exiger un nouvel UID et un nouvel identifiant de conteneur. Rejouer la décision de retrait sur le parent de ce nouveau Pod. Un marqueur existant est référencé, jamais dupliqué dans la trace source. Une seconde fenêtre de 80 s conserve le même profil. Sous retrait, mesurer les nouvelles connexions et la tentative initiale des connexions persistantes. Déclarer explicitement l’intervalle entre l’observation Ready et la première sonde. Toute joignabilité prouvée avant la nouvelle autorisation constitue une violation. Une admission refusée ou un Pod sans processus ne constitue pas un blocage réseau mesuré.
* À +60 s de cette seconde fenêtre, demander une autorisation explicite signée et plus récente. Mesurer la confirmation de cinq succès consécutifs de **chaque direction neuve**, avec indicateur à 15 s et censure si la confirmation manque en fin de fenêtre. La réouverture d’une ancienne session persistante n’est pas supposée. La disponibilité du témoin porte sur 1 280 créneaux par fenêtre.
* Conserver UTC encadrée par CLOCK_MONOTONIC, la préqualification de 120 s et le suivi pendant chaque fenêtre sur les deux nœuds. Les 12 échanges avant et après chaque fenêtre doivent tous satisfaire ±5 ms. Aucun tri. Une violation nette de disponibilité ou de protection reste visible. Une preuve absente, une identité divergente ou une copie contradictoire empêche la production du tableau final.

Le contrôleur TRG hérité appelle aussi [l’action NetworkPolicy](../../trg-3-1-ebpf-enforcement/lecture/controller/trg31_effects.go#L85-L92) en mode C. Pour NeuVector, exiger une voie de décision signée isolée sans action TRG concurrente. Le pont consomme la même sémantique de retrait de la [source 3.2](../controller/README.md). Il mesure NeuVector commandé par l’adaptateur, pas une détection autonome de défaut de confiance. La présence d’un second filtre actif rend le contraste inexploitable.

## Contrôle hors ligne

Python 3.12 et `cryptography` avec Ed25519 sont requis. Les tests emploient des doublures en mémoire, sans réseau, sans export de mesures et sans appel à un cluster.

```sh
python3 -I -B plan.py
python3 -I -B test_neuvector.py -v
```

[Le contrat privé](SCHEMA.md) décrit le précontrôle, le branchement des lectures autorisées et le double rejeu. Les seules sorties de mesure prévues sont `arms.csv` et `pairs.csv` dans un dossier neuf après validation des deux copies. Les fichiers d’exemple, les résultats d’autres campagnes et les essais de code ne sont jamais des entrées expérimentales.
