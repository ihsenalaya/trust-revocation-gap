# Références et écarts de terrain

| Propriété | Référence kind | Cible AKS | Portée du changement |
|---|---|---|---|
| Infrastructure | Deux workers sur un hôte WSL | Deux nœuds de 4 vCPU, 16 Gio chacun, modèle D4as_v7 | Seule la disponibilité de l'offre a été examinée. Les démarrages, le placement physique et la charge système demandent une nouvelle qualification |
| Kubernetes | 1.35.0 | 1.35.10 GA retourné pour France Central | Version effective, OS Ubuntu 24.04, noyau, images et runtime à inventorier après création |
| Runtime | containerd 2.2.0 | containerd géré | Observer UID et CID sur chaque nœud. Aucun accès aux Pods miroirs du plan de contrôle |
| CNI | kindnet ou Cilium 1.20.6 selon voie | CNI Overlay et Cilium géré | Aucun second CNI. La visibilité des verdicts et celle des identités restent à démontrer |
| Heure | Domaines partageant un hôte | Domaines monotones séparés | Intervalle d'écart inter-nœuds nécessaire en plus de la qualification de dérive |
| Dépôt d'images | Préchargement local et références antérieures | ACR privé, huit images d'instruments Linux amd64 relues | L’empreinte au registre ne certifie ni la signature ni le lancement sur le bon nœud |
| Données | Archives historiques | Deux comptes GPv2 et tampon CSI à qualifier | Contrôler chaque restauration, charge utile et extension |
| Identité | Inventaire kind et CLI locale | ARM, UID du namespace système et boot par nœud | Aucun contrôle de WSL ne vaut preuve de l'identité AKS |
| Évaluation | Unités historiques 2.5 | Plan séparé avec témoins appariés et extension Kyverno | Aucun remplacement d'une acquisition Azure par une observation antérieure |

Consulter les [contraintes des pools](https://learn.microsoft.com/en-us/azure/aks/use-system-pools), les [versions prises en charge](https://learn.microsoft.com/en-us/azure/aks/supported-kubernetes-versions), [Cilium géré](https://learn.microsoft.com/en-us/azure/aks/azure-cni-powered-by-cilium) et [l'observabilité réseau étendue](https://learn.microsoft.com/en-us/azure/aks/use-advanced-container-networking-services). Le service supplémentaire de visibilité n'est pas activé. Si la télémétrie nécessaire à l'attribution manque, suspendre la seule voie concernée et documenter les événements inaccessibles.
