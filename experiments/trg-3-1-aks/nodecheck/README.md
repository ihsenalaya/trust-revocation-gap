# Préqualification des deux nœuds privés

Ce lot ne lance aucune charge. Les sondes demandent le cluster AKS déjà admis. Toute absence de mesure, de contrôle, de réponse authentifiée ou de copie vérifiée interdit l’ouverture de la tranche. Un succès ne vaut que pour la session, ses nœuds et son intervalle de validité. Cette préqualification ne constitue ni une unité de la matrice ni une autorisation de déploiement.

## Contrat de l’orchestrateur Azure

Conserver côte à côte `nodecheck/` et `storage/`. Les trois Jobs utilisent l’image Linux Python MCR épinglée dans `bounds.py`. Ils ne modifient ni n’installent aucun composant hôte. Les sources Python sont projetées en lecture seule depuis des ConfigMaps immuables. Les seuls prérequis applicatifs sont la bibliothèque standard et les deux sources de stockage gelées. Aucun droit au démon de conteneurs, montage hôte, accès au système de fichiers de l’hôte, privilège de traçage ou accès à une horloge sur Internet.

Commandes de préparation autorisées uniquement dans l’environnement Azure contrôlé, avec les fichiers gelés et les droits habituels de l’orchestrateur.

```sh
python3 -I -B -S nodecheck/test_nodecheck.py
python3 -I -B -S nodecheck/render.py --pins
TRG_NODECHECK_AZURE=1 python3 -I -B -S nodecheck/render.py INVENTAIRE SHA256_BRUT DESTINATION_NEUVE
```

Les tests construisent les mesures entièrement en mémoire, hors campagne. Le rendu crée trois listes Kubernetes JSON privées. L’empreinte en entrée est celle des octets d’inventaire fournie par le gestionnaire d’admission indépendant. Vérifier cette empreinte hors du chemin privé et conserver l’inventaire original. L’identité du contenu dans les rapports utilise sa version JSON canonique, clés triées, sans espaces, ASCII.

L’inventaire est un objet strict. Utiliser uniquement les champs du tableau. Les empreintes SHA-256 sont hexadécimales minuscules. Pour les chaînes, hacher les octets UTF-8 exacts du champ sans guillemets, saut de ligne ni changement de casse. Le certificat est haché sur ses octets projetés complets.

| Champ | Valeur attendue |
|---|---|
| `schema`, `campaign`, `image` | `trg.aks.nodecheck/1`, campagne et image agréées figurant dans `bounds.py` |
| `session`, `batch` | 20 chiffres hexadécimaux aléatoires neufs et numéro positif de la tranche |
| `opens_ns`, `expires_ns` | UTC en ns entières. Fenêtre de 180 à 900 s incluant lancement, mesure, scellement et contrôle. Prévoir une marge réelle |
| `plan_sha256`, `cluster_id_sha256` | Matrice gelée et identifiant ARM vérifié par l’autorité externe |
| `ca_sha256`, `kube_system_uid_sha256`, `namespace_uid_sha256` | CA de l’API cible, UID du namespace kube-system et UID de trg-aks-system |
| `code_sha256`, `storage_sha256` | Sortie de `--pins` contrôlée contre les sources gelées |
| `api_service`, `api_private` | IPv4 du Service de l’API et de l’endpoint privé, réservées à l’inventaire interne et conformes aux plages du module Terraform |
| `nodes` | Deux champs, `a` et `b`, correspondant aux deux nœuds admis et à leurs rôles fixes |

Dans chaque objet nœud, fournir le champ exact `name` issu de metadata.name. Les champs `uid`, `provider`, `system`, `machine`, `boot` contiennent les empreintes des valeurs metadata.uid, spec.providerID, status.nodeInfo.systemUUID, machineID et bootID. Les champs `kernel`, `os`, `runtime`, `kubelet` contiennent les valeurs textuelles de kernelVersion, osImage, containerRuntimeVersion et kubeletVersion. La présence de deux ensembles d’identifiants distincts établit la séparation des VM observées. Elle ne prouve pas une séparation physique des hyperviseurs.

L’admission vérifie la provenance ARM et l’état libre des ressources avant le rendu. Le groupe de contrôle reste seul autorisé à créer ces objets et à vérifier le routage, la résolution des noms internes et l’absence de règles réseau additives plus larges. Les droits de modification d’un Pod ou de création d’un autre Pod dans ce namespace doivent rester protégés. Fermer tout canal de démarrage privilégié avant le premier essai.

## Ordre et protection

1. Dans le namespace dédié, créer par le gestionnaire de secrets un Secret immuable nommé `nc-<session>-key`. Il comporte trois valeurs binaires aléatoires indépendantes de 32 octets chacune, `challenge`, `proof-a` et `proof-b`. Ne pas les mettre dans un argument, une ConfigMap, un journal ou un artefact public. La sonde A ne monte que la clé du canal et sa propre clé de preuve. B fait de même. Le Job de scellement ne monte que les clés de preuve.
2. Créer les seuls objets de `preparation.json`, sans remplacement. Contrôler leur propriété et l’activation des politiques réseau. A et B utilisent deux comptes Kubernetes distincts. Chaque rôle autorise la lecture du seul nœud prévu, des deux UID de namespace et la lecture et modification de sa seule ConfigMap de résultat. L’API vérifie la version et l’état initial au moment de la modification. Les rapports deviennent immuables lors de l’écriture. Les noms et les destinations sont fixés par le rendu.
3. Démarrer les deux Jobs de `sondes.json` ensemble. Un seul canal interne TCP est admis, de A vers le Service de B, sur le port 18443. Le seul autre trafic des sondes concerne DNS interne et API privée par TLS. Refuser toute injection non prévue. Les conteneurs sont non privilégiés, sans capacité Linux, sans jeton cloud, sur système de fichiers racine en lecture seule. La projection Kubernetes est de courte durée et limitée à l’API. Les objets Node sont contrôlés au début puis au moins toutes les 15 s et à la fin. Toute lecture manquante, identité modifiée, pression Kubernetes, disponibilité insuffisante ou perte de suivi invalide la session.
4. Attendre la fin des deux Jobs y compris s’ils sont en erreur. Contrôler les UID et les états des ConfigMaps. Créer le Job de `scellement.json` aussi en cas de refus afin de conserver les mesures accessibles. Une mesure absente reste absente. Seul ce Job distinct emploie le compte Workload Identity `trg-collector` et les destinations Azure autorisées par le stockage de campagne. Les données bornées de la préqualification transitent dans son volume mémoire privé. Aucune autre activité ne doit être en cours. Les preuves sont stockées dans le flux `preflight-v1/batch-NNNN/nodecheck/<session>` sous le préfixe et la campagne du collecteur. Le format est celui de `storage/collector.py`, avec deux copies et reçu de scellement. À défaut de stockage, suspendre, préserver les objets en place et diagnostiquer l’incident.
5. Conserver l’empreinte `NODECHECK_MANIFEST` dans le journal d’admission. L’ouverture demande les deux sondes et le Job de scellement terminés avec succès, un seul Pod originel par rôle, aucune substitution, et le marqueur `NODECHECK_ADMISSIBLE` de la bonne tranche. La règle `backoffLimit=0` ne dispense pas de contrôler les UID de Pod. Un second contrôle en lecture seule peut réutiliser le contexte du Job de scellement avec la commande `python3 -I -B -S /opt/trg/nodecheck/seal.py verify SHA256_MANIFESTE` et un nom de Job neuf. Le résultat doit être actuel, lié au même plan et à la même tranche. Un contrôle expiré reste consultable mais n’autorise plus un départ. Le gestionnaire doit indépendamment contrôler horloges, identités, budget, pressions et stockage pendant toute la tranche.
6. Fermer la session en préservant les empreintes, toutes les erreurs et les incidents. N’autoriser le retrait ciblé des objets transitoires qu’après double vérification du stockage et de leurs UID. Ne réutiliser ni noms ni clés et ne pas choisir la meilleure fenêtre.

## Interprétation et limites

Chaque nœud effectue **481 lectures primaires** à période de 250 ms, avec une tolérance de 50 ms pour l’écart consécutif et pour la grille de départ. Le suivi couvre au moins 120 s entre la fin de la première lecture et le début de la dernière. Chaque UTC est encadrée par deux lectures monotones. L’amplitude est le maximum de UTC moins avant, moins le minimum de UTC moins après. Les relevés auxiliaires de fin d’échange renforcent la vérification. La limite inclusive vaut 5 000 000 ns. Conserver les fenêtres complètes, sans filtrer les valeurs extrêmes.

Le canal utilise un défi par pair et un HMAC de session sur chaque message orienté et numéroté. Les pseudonymes de connexion et les relevés échos des deux pairs doivent coïncider exactement. Deux nouvelles connexions ne peuvent pas constituer les deux moitiés d’une même série. T1 et T4 sont l’envoi et le retour côté A, T2 et T3 les bornes côté B. La causalité des transmissions donne pour B moins A l’intervalle de T3 moins T4 à T2 moins T1. Élargir chaque côté de la somme des deux amplitudes locales observées. L’ensemble de chaque intervalle doit être compris entre −5 et +5 ms. Aucune hypothèse de symétrie du trajet. La correction appliquée à B est l’opposé du centre entier de l’enveloppe globale. Chaque entrée `corrected_b_ns` contient l’indice, l’UTC corrigée, les bornes globales basse et haute puis les deux bornes de cet échange.

Cette correction est relative à l’horloge de A. Une erreur commune de UTC reste possible sans référence externe. Les horloges monotones ne sont jamais soustraites directement entre VM. L’égalité d’un identifiant de machine, de démarrage ou de nœud ferme la voie multi-VM. Aucun changement de cible ou repli vers une seule machine n’est autorisé.

Le contrôle vérifie aussi l’identité de démarrage exposée au conteneur, le décalage d’espace de temps, le type et les contrôleurs cgroup v2, la lecture et la structure d’en-tête du BTF du noyau, ainsi que son empreinte avant et après. Les compteurs PSI CPU, mémoire et E/S sont conservés sans seuil numérique inventé. Un système de fichiers masqué entraîne un refus, sans modification des droits. La disponibilité du BTF ne prouve pas l’attachement d’un programme de contrôle ni l’attribution d’un verdict réseau. Les clés de session et l’intégrité Kubernetes sont des hypothèses de confiance. La mesure ne peut pas démontrer à elle seule qu’un noyau compromis dit la vérité.
