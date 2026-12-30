# Vérification AKS et périmètre des résultats

## Ce que les mesures ne permettent pas de conclure

Les résultats du contrôleur et ceux de la feuille eBPF proviennent d'essais distincts. Aucune mesure ne permet d'additionner leurs durées comme s'il s'agissait du même retrait. Les deux relectures AKS de décision ne créent pas un Pod sous le webhook TRG 3.2. Les neuf contrôles P1/P4 observent le cycle de vie, les changements d'identité et les processus. Ils n'exercent pas une migration forcée ni un remplacement admis après panne de l'agent.

Le contrôle actif de la feuille utilise uniquement les capacités BPF et NET_ADMIN dans le conteneur ciblé. À la dernière inspection, le namespace protégé du bras intégré était absent et les deux nœuds ne portaient pas les marqueurs d'éligibilité de cette version. Les liens non épinglés du test feuille ont la durée de vie du processus. Le chemin parent de Pod, cgroup enfant, journal signé de l'agent, démarrage du conteneur et reprise de liens persistants sur les deux nœuds reste à qualifier avant de tester une préservation de l'isolement après un crash de l'agent.

## Comparaison HTTP NeuVector

L'[inventaire à 23 h 32 UTC](neuvector/daemonsets.json) couvre les 16 namespaces avec le même ensemble d'UID avant et après lecture. Neuf DaemonSets observés, aucun Enforcer identifié par nom ou image, deux agents Cilium prêts. Le contrôle `kubectl auth can-i` du 30 décembre à 23 h 51 UTC a refusé la création de DaemonSets dans le namespace NeuVector, de namespaces, de ClusterRoles, de ClusterRoleBindings, de CRD et de ValidatingWebhookConfigurations. Les droits temporaires de lecture ont suffi pour l'inventaire.

Le rendu du chart core 2.12.0, SHA-256 `4e2525e10b8af7fa97efd5af31c91ecb1611be6cd5a91a642e9c30a03641f06b`, comporte 9 CRD, 12 ClusterRoles, 13 ClusterRoleBindings et un DaemonSet privilégié avec hostPID. [Installation Kubernetes documentée par SUSE](https://documentation.suse.com/cloudnative/security/latest/en/kubernetes.html). Le déploiement n'a pas été effectué. Étendre les droits de lecture aux objets d'installation ne suffirait pas à rendre le contraste valide. Il faudrait aussi vérifier que seul le moteur du bras actif applique la règle sur le trafic HTTP et qualifier l'agent TRG intégré. Le [lecteur par paire](neuvector/HTTP.md) permet la publication dès la première paire complète. Aucun des 16 bras n'est renseigné avec des valeurs simulées.

## Deux pilotes IngressNightmare

Les [six contrôles de signature et d'admission Kyverno](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/kyverno/ADMISSION_AKS.md) sont des requêtes en dry-run serveur. Le retrait a été fourni au banc. Les images de laboratoire gardent une signature valide, mais l'API refuse Blue et accepte Green après la mise à jour. Ces résultats ne prouvent pas le déploiement des images ou la transmission automatique de la décision.

[Les sondes d'isolation](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg/ISOLATION_AKS.md) et [l'analyse de leur portée](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg/PORTEE_RESEAU.md) n'établissent pas l'isolation des services de l'hôte et de toutes les sorties. Le profil de l'AKS 1.35.10 indique une API privée et des nœuds sans IP publique, une sortie de type LoadBalancer et aucune attestation de restriction IMDS. Ces observations ne démontrent ni sortie effective ni blocage complet. Le [paramètre IMDS d'AKS](https://learn.microsoft.com/en-us/azure/aks/imds-restriction) n'a pas été modifié. Aucun déploiement des deux versions historiques, aucun trafic d'exploitation. Les délais de confinement, de bascule et d'isolation, ainsi que les erreurs HTTPS pendant le transfert, ne sont pas mesurés.

## Intégrité

Les arbres Git ont été comparés sur tous les chemins hors de l'arborescence d'expérience correspondante, avant publication et après les acquisitions. Chaque contrôle compare les identifiants des objets et leurs modes. Pour reproduire les empreintes, utiliser git ls-tree -r --full-tree, écarter uniquement les chemins commençant par le préfixe indiqué et conserver l'ordre de Git avec une fin de ligne LF par entrée.

| Référence | Préfixe exclu | Entrées comparées | Empreinte SHA-256 inchangée |
|---|---|---:|---|
| b3d87a705bd0daceb2a9bc8e8a7b8511b151dba8 | experiments/trg-3-1-aks/ | 9 344 | f7c427dc9b43c2c1267def96538dca3847bd1463be86fbe8c573546753cbecb7 |
| 257c97d699c872462b89d22382dfb49f6d954471 | experiments/trg-3-2-aks/ | 10 354 | f8f011e8f071d9a7938a6bf28fa0fe940439f052af90cced61bb839cddb3a86f |

Aucun changement du manuscrit, de ses fichiers éditoriaux ou de la campagne historique kind. Les deux versions AKS restent dans des branches distinctes. Les synthèses contiennent les empreintes des acquisitions. Les journaux détaillés, les clés privées et les identifiants du cluster ne sont pas livrés.

## Fin de session

Au dernier contrôle, aucun Job actif dans le namespace du collecteur ni Pod de collecte 3.2 restant. Les charges de référence statiques ont été conservées. Les contrôles temporaires ont été retirés par identité après sauvegarde. Les 10 attributions de cette session et les 7 définitions temporaires de lecture ont ensuite répondu 404 sur les 17 vérifications. Aucune définition parmi les sept ne figurait dans la liste des rôles personnalisés. Run Command est désactivé.

Le [reçu expurgé](results/closure.json) indique que l'arrêt d'AKS a réussi le 30 décembre 2026 à 23 h 58 min 02 s UTC, soit le 31 décembre à 0 h 58 min 02 s à Paris. Cluster et pool Stopped, opérations Succeeded. Aucune VM de commande dans le groupe du laboratoire. Les comptes de stockage et le registre sont conservés. L'arrêt ne prouve pas l'absence de frais résiduels.
