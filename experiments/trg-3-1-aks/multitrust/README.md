# TRG 3.1 multi-artefacts pour AKS

## Périmètre et preuve attendue

Cette extension assemble le contrôleur et le webhook du parent `19d3b7bb60a951c29bf20e89963715da3588b602`, dans le sous-arbre `experiments/trg-3-1-ebpf-enforcement/lecture`, sur les sources `operator/` énumérées dans son `controller/base.sha256`. Elle ne déploie rien. Le succès doit être établi par la tâche distante, son journal intégral et ses empreintes. Des tests sur clients Kubernetes simulés ne démontrent ni le comportement du serveur AKS, ni la révocation de communications.

## Assemblage dans Azure

Un environnement autorisé dans Azure fournit le seul dossier `multitrust/` comme contexte, en UTF-8 et fins de lignes LF, sans secrets. ACR Tasks requiert un registre et les droits de déclencher une tâche puis de pousser le dépôt cible. Les téléchargements du constructeur concernent Docker Hub, GitHub raw, le proxy Go et son stockage, et le service public de sommes Go. La tâche n'a besoin d'aucun accès à AKS. Elle utilise une image [Go 1.27.5 bookworm](https://hub.docker.com/v2/repositories/library/golang/tags/1.27.5-bookworm) figée par le digest de manifeste linux/amd64. [Dockerfile officiel](https://github.com/docker-library/golang/blob/master/1.27/bookworm/Dockerfile). La commande de soumission asynchrone suit [az acr build](https://learn.microsoft.com/en-us/cli/azure/acr#az-acr-build).

```bash
bash multitrust/acr.sh "$ACR"
```

La commande ne boucle pas, ne lance qu'une tâche et ne télécharge aucun résultat. La durée maximale demandée est de 600 s. Le prix dépend des secondes CPU facturées, du contrat et des autres frais du registre selon la [tarification ACR](https://azure.microsoft.com/en-us/pricing/details/container-registry/). Le délai ne garantit aucun montant facturé. Vérifier la marge disponible et les coûts annexes dans l'environnement de soumission. Toute relance ou autre cible de construction est une tâche supplémentaire.

Le constructeur `fetch.py` sélectionne les seuls chemins de code attendus au SHA parent et vérifie chaque SHA-256 avant écriture. Aucune archive du dépôt entier n'est téléchargée. Le script `test-acr.sh` exige les tests clefs, l'absence de tests ignorés au niveau supérieur et les empreintes des binaires. Il génère deux archives d'entrées et de sources assemblées, sans données expérimentales. Il imprime les sommes et le nombre de tests de premier niveau. L'image finale par défaut contient uniquement `/trg-controller`, en utilisateur 10001, sans shell. La cible `admission` fournit `/trg-admission`. La cible séparée `receipts` est une image de fichiers sans exécutable. Elle contient les archives et traces de **sa propre construction**. Avec le seul dernier étage `controller`, seules les empreintes et les traces imprimées dans ACR demeurent accessibles. Une reconstruction ultérieure ne prouve pas l'identité d'une précédente exécution.

Pour un agent Linux de CI disposant déjà du parent extrait dans Azure, l'alternative ci-dessous exige un dossier de sortie neuf hors parent et aucun accès au cluster. Le script vérifie les empreintes des sources utilisées même sans dossier Git. Les tests de rendu créent dans cette sortie des gabarits inertes, dépourvus de credentials utilisables. Le dossier contient les sources Go assemblées, les binaires et les journaux.

```bash
TRG_GIT_SHA=19d3b7bb60a951c29bf20e89963715da3588b602 \
    bash multitrust/build.sh "$PARENT" "$NEW_OUTPUT"
```

Prévoir Linux amd64, Bash, outils GNU, patch ou git apply, Python 3, Go 1.27.5 et le cache ou le proxy Go. Le module est copié dans un nouvel arbre, avec le seul ajout au go.mod de json-patch v4.12.0+incompatible déjà référencé dans go.sum pour le faux client. Les binaires statiques utilisent `-trimpath`, sans données VCS. Avant les essais, figer le digest d'image publié, les entrées, les scripts, le plan ordonné, les paramètres de l'opérateur, la configuration source et la version du protocole.

## Inventaire et modes

Sans variable `TRG31_PLAN`, le chemin mono-artefact et ses contraintes 3.1 restent ceux du parent. Avec cette variable, le chemin désigne un fichier JSON monté en lecture seule. La variable vide est une erreur. Charger exactement le même plan pour le contrôleur et, en protection active, pour le webhook. Le processus lit ce fichier au démarrage. Toute modification exige un nouvel essai. La position de chaque cible, à partir de zéro, fournit son numéro `slot`.

Le générateur accepte sur son entrée standard une liste JSON ordonnée. Chaque ligne logique contient exclusivement les cinq chaînes `namespace`, `assessment`, `workload`, `image`, `criticality`. Une cible désigne une ATA et un Deployment dans un namespace dédié préfixé `trg31-`, distinct de `trg31-system`. Chaque image doit porter une référence exacte par digest sha256, unique dans le groupe. L'ordre et la répartition des classes sont à figer avant les bras. Les débits indiqués ci-dessous illustrent des réglages explicites de client Kubernetes à confirmer avant l'évaluation.

```bash
python3 -I -B -S multitrust/inventory.py p3 --strategy PeriodicUniform \
  --mode native --budget 0 --qps 40 --burst 60 < "$SLOTS_P3" > "$PLAN_P3"
python3 -I -B -S multitrust/inventory.py p5 --strategy Adaptive \
  --mode native --budget 120 --qps 40 --burst 60 < "$SLOTS_P5" > "$PLAN_P5"
```

Le fichier produit porte `version=1`, `strategy`, `mode`, `action`, `tauSeconds`, `budgetPerMinute`, `kubeQPS`, `kubeBurst`, et `targets`. Chaque cible ajoute `degradedSeconds` et `untrustedSeconds`. L'analyseur Go est générique pour 1 à 80 cibles, y compris les tests hors matrice. Le générateur restreint l'inventaire au profil prévu. Les ATA doivent reprendre intégralement ces paramètres, une source `ControlledEvidence`, le nom, le type et le namespace du Deployment et le digest.

| Profil | Taille et classes | Stratégie | τ en s | Seuils en s | Politique |
|---|---|---|---:|---|---|
| P3 | 10, 20, 40 ou 80 Medium | PeriodicUniform | 3 | 15 et 60 | evict si révoqué, quarantine si dégradé ou non fiable |
| P5 120 | 4 High, 4 Medium, 4 Low | PeriodicUniform ou Adaptive | 6 ou 9 | 9 et 120 | audit pour les trois états |
| P5 180 | mêmes 12 cibles | PeriodicUniform ou Adaptive | 4 ou 6 | 6 et 120 | audit pour les trois états |

P3 conserve la réduction à zéro et les évictions sous préconditions d'UID et de version. Il ajoute les refus réseau et les règles de protection 3.1 aux transitions dégradées et non fiables. Le P3 historique audite ces deux transitions. La comparaison doit déclarer cet écart ainsi que la répartition entre namespaces, les appels d'inventaire et leurs coûts de contrôle. Une réautorisation fraîche ne remonte pas automatiquement le nombre de répliques.

P5 conserve le calcul `scheduling.NextDue`, le cache `LastCheckedAt`, la collecte et l'appel à `Reconcile` du contrôleur historique en mode audit, sans canal d'autorisation. Les périodes Adaptive High, Medium et Low sont 4,5, 6 et 9 s à 120, puis 3, 4 et 6 s à 180. Les paramètres et la stratégie varient ensemble. Le répartiteur remplace le déclenchement historique par watches, le client est direct et les événements de transition vont au journal local. Ce port ne permet pas de confondre résultats historiques, variante native et variante contrôlée.

## Intégration et limites

- Choisir une seule instance active, stratégie Recreate, sans chevauchement ni reprise concurrente. Le plan est statique. Configurer `TRG31_BACKEND=B` ou `C`, une valeur commune de `TRG31_CILIUM=0` ou `1` et le paramètre `--max-concurrent-reconciles=1`, 2, 4 ou 8. L'inventaire répartit les décisions B et C. Le composant d'attachement eBPF 3.1 demeure mono-cible et sa couverture multi-cible éventuelle doit être qualifiée séparément avant tout essai C.
- Pour chaque cible active, déployer initialement le Deployment à zéro réplique avec le sélecteur et le label `trg31.io/target=<workload>`. Respecter le gabarit du parent avec conteneur app, compte trg31-app sans jeton et ConfigMap trg31-probes. Configurer dans le namespace la ConfigMap `trustgap-controlled-evidence` et ses clés `baseURL` et `trustedPublicKeyB64`, et une source signée par artefact ou un service compatible. La vérification cryptographique est celle du parent. Réserver les écritures des configurations et des autorités aux acteurs de confiance.
- L'admission active invoque `/trg-admission webhook`, HTTPS 8443, `/validate`, certificats dans `/tls`, règles sur créations et modifications de Pods dans les seuls namespaces protégés, fermeture sur erreur. En C, `TRG31_GATE_IMAGE` est le digest de l'init. Les modifications de métadonnées conservant la spec sont admises selon la garde 3.1. La vérification multi-cible recoupe le hash de spec, le sélecteur et le gabarit avec l'ancre. Les deux relectures supplémentaires contrôlent la stabilité des versions au cours de l'examen, sans garantir une transaction entre ressources.
- En P5 audit, utiliser le contrôleur B, sans webhook et sans droits d'action. Les droits requis par profil sont des lectures de Deployment, ATA, configuration de source et injection de fautes, plus mise à jour du status ATA. Le mode actif requiert en plus les droits 3.1 pour les ancres et canaux liés aux UID, listes de ReplicaSets et Pods, politiques contrôlées, modification du Deployment et évictions. Limiter les autorisations à chaque namespace. Le webhook dispose uniquement de lectures sur ses objets. Ne pas exposer les plans, URL internes ou traces brutes en public.
- Le plan actif ne réutilise pas une ancre étrangère. Une preuve de version inférieure ou non fraîche ne lève pas un refus. Le redémarrage recharge les ressources externes et vérifie leur propriété. La file, les compteurs, les délais de reprise et les seaux de débit sont propres au processus. Une perte de l'ancre exige une reprise administrée. Le mode audit ne produit aucun bail, y compris si son status est TRUSTED.

## Débit, priorité, mesure

L'ordonnanceur accepte un seul travail simultané par cible. En cas d'échec, il prévoit trois réessais espacés de 250 ms, 500 ms et 1 s avant un contrôle périodique ultérieur après 15 s au minimum. La limite d'une réconciliation est de 10 s, sous réserve de clients honorant l'annulation. Les reprises internes éventuelles des transports ont leur propre sémantique. Les appels directs Kubernetes du contrôleur partagent un seau de jetons `kubeQPS` et `kubeBurst`. La découverte API, les opérations d'infrastructure et le client distinct du webhook ne font pas partie de ce total.

En mode `native`, les budgets 120 et 180 sont nominaux. Les lectures de preuves n'ont aucun limiteur partagé. La file sert les échéances les plus anciennes avec rotation des égalités. En mode `controlled`, les départs et les autorisations d'appel HTTP logique sont espacés au minimum de l'arrondi supérieur de 60 s divisé par le budget. La première autorisation attend un intervalle depuis l'initialisation du limiteur. Cela ne borne ni les arrivées réseau ni la somme d'instances concurrentes. En Adaptive contrôlé, la priorité croît selon le retard rapporté à la période. À partir de deux τ de retard de file, la plus ancienne échéance passe en tête. L'absence de famine suppose des réconciliations finies et des ressources disponibles. Cette règle ne garantit pas la fraîcheur sous saturation.

Les traces stdout `trg31_multi_start`, `dispatch`, `source`, `end` et `audit` partagent le préfixe `trg31_multi_`. Les appels sources portent `X-TRG-Request-ID`. Les repères `increment`, `start` et `end_headers` donnent UTC encadré par deux lectures CLOCK_MONOTONIC du processus. Le premier précède l'incrément, le dernier correspond au retour HTTP avant lecture complète du corps. Les horloges monotones d'hôtes distincts ne sont pas directement comparables. L'événement `trg31_decision` décrit le calcul précédant la persistance. Vérifier séparément la publication puis les effets observés.

Métriques préfixées `trg31_multi_` disponibles sur le port contrôleur 8080 par défaut.

| Série | Mesure |
|---|---|
| ready, inflight | Cibles éligibles en attente et travaux en cours |
| wait_seconds | Retard de départ par classe |
| source_gets_total | Appels logiques par mode, classe et position |
| kube_requests_total | Tentatives du transport direct par issue |
| operational | Dernier état de canal acquitté par cible |
| retry_exhausted_total | Séries de réessais épuisées par classe |

Rapprocher lectures de source et compteurs dans les deux fenêtres préenregistrées de P5. Contrôler identité de processus, compteurs, erreurs, cache et opérations en vol. L'égalité de coût nécessite des mesures indépendantes, y compris les tentatives défavorables. Les tests de la file, des 80 objets signés, des 12 décisions d'audit, des reprises à génération inchangée, des erreurs 503, 429 et 409 et des contrôles d'admission ne remplacent pas ces mesures.
