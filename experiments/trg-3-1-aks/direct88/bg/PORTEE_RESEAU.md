# Portée de la vérification d'isolation sur AKS

**Verdict hôte et destinations publiques — INCONCLUSIVE.** La réanalyse des deux contrôles retrouve dans chaque archive les six NetworkPolicies de `trg31-bg` attendues. Pour les deux clients portant les rôles blue et green, ces objets n'autorisent explicitement en sortie que TCP 8080 vers le backend du même run. La restriction concerne les identités des sondes inoffensives au moment des relevés.

Les deux archives des sondes ne contiennent ni vue des CNP et CCNP ni état des CiliumEndpoints. Les connexions à IMDS n'ont transmis aucune donnée applicative. Un délai dépassé sur ce trajet ne permet pas de déduire ce qui se passerait vers toutes les destinations. Aucun trafic d'essai vers un hôte ou un service public n'a été généré pour ce contrôle complémentaire.

## Relecture

```sh
python3 -I -B test_scope.py
python3 -I -B scope_review.py --archived < controle-initial.json
python3 -I -B scope_review.py --archived < controle-warm.json
```

Entrée attendue pour chaque archive, le fichier des cinq journaux et des huit politiques relues utilisé par [le vérifieur](audit_probe.py). Les deux objets du second namespace ne sont pas inclus dans le dénominateur de six. L'empreinte en sortie est calculée sur le JSON trié et compact. Le code 2 signale une couverture insuffisante pour autoriser les binaires historiques.

## Vérification ciblée en lecture

Si les Pods de contrôle sont encore actifs, le responsable du laboratoire peut relever leur état dans le contexte AKS privé déjà autorisé. Le lecteur ne les recrée pas. Les fichiers d'entrée restent privés.

```sh
sh read_paths.sh bg31-261230-01 > lecture-privee.json
python3 -I -B scope_review.py < lecture-privee.json
```

La commande ne fait que des GET à l’API Kubernetes. Elle lit les NetworkPolicies et vérifie la présence de CNP dans le seul namespace applicatif, puis les Pods et [CiliumEndpoints](https://docs.cilium.io/en/stable/network/kubernetes/ciliumendpoint/) nommés des deux clients et du backend d'écho. L'option finale `ccnp` du script shell, réservée à une permission LIST préexistante sur les CCNP, réduit le résultat global à une présence, une absence ou une inconnue. Une erreur 403 ou un capteur absent ne valide aucune absence. Une présence requiert d'examiner séparément l'applicabilité réelle des règles.

Le rapprochement vérifie nom, UID du propriétaire, IP, nœud, placement, image du Pod, état et identités distinctes. Si les informations de politique sont disponibles, le lecteur recherche les deux directions en mode appliqué et une unique destination explicitement permise vers l'identité du backend sur TCP 8080. Les champs sont définis notamment dans le [type CiliumEndpoint de la version 1.18.12](https://github.com/cilium/cilium/blob/v1.18.12/pkg/k8s/apis/cilium.io/v2/types.go). Cette version illustre le schéma de lecture. La version effective du cluster est à vérifier indépendamment. Un endpoint terminé ou un champ absent empêche le rapprochement. Le résultat reste ponctuel et l'activation n'est jamais automatique.

## Pourquoi la visibilité compte

- Kubernetes combine les autorisations applicables. Une nouvelle règle peut ouvrir un trajet malgré le refus par défaut. Les communications depuis le nœud local font l'objet d'une exception. Voir [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/).
- [Azure CNI Powered by Cilium](https://learn.microsoft.com/en-us/azure/aks/azure-cni-powered-by-cilium) prend en charge les CNP L3/L4 et CCNP. Sur AKS, `ipBlock` ne permet pas de sélectionner les IP de nœuds ou de Pods. Les Pods `hostNetwork` partagent l'identité de l'hôte. Le routage eBPF hôte est une option séparée avec configuration `BpfVeth` explicite. Ce mode n'atteste aucune règle d'isolation. La présence d'un plan de données Cilium ne suffit pas à le déduire.
- Les [entités Cilium](https://docs.cilium.io/en/stable/security/policy/layer3/) distinguent hôte local, nœuds distants, extérieur du cluster et serveur API. Sur AKS, le transit du contrôle par les nœuds peut masquer la source du webhook en ingress. Une exception large pour les nœuds ouvrirait un autre trajet. Les candidats en `/32` de [network_review.py](network_review.py) restent inapplicables si la source est un nœud. Ne pas élargir automatiquement les droits.
- La [restriction AKS d'IMDS](https://learn.microsoft.com/en-us/azure/aks/imds-restriction) concerne les Pods sans réseau hôte. Elle doit être confirmée sur le cluster effectif. Aucun changement de nœud, de Cilium ou de configuration Azure n'est effectué ici.

## Action minimale si la vue cluster est absente

Obtenir, auprès d'un lecteur déjà autorisé, un relevé borné et expurgé de l'applicabilité des CCNP, de la configuration effective des exceptions d'hôte et des politiques des endpoints ciblés. Recouper avec les preuves de restriction de sortie de l'infrastructure déjà disponibles. Ne pas accorder de nouveau droit global aux Pods du banc. Une [interdiction Cilium explicite](https://docs.cilium.io/en/stable/security/policy/deny/) sur les catégories hors périmètre, limitée aux seuls rôles de l'expérience, constituerait un changement à qualifier séparément, notamment au regard de l'API privée et du webhook. Aucune règle supplémentaire n'a été appliquée. En l'absence de preuve indépendante, les essais d'admission à blanc restent dissociés du démarrage des images historiques.
