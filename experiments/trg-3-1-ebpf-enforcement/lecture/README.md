# TRG 3.1 · prototype expérimental

[État de la campagne](STATUS.md) · [Résultats et limites](TRG_3_1_RESULTS_FR.md) · [Validation](VALIDATION.md) · [Rejeu](REJEU.md) · [Protocole](plans/PROTOCOL.md)

## Architecture et frontière de confiance

| Composant | Autorité | Limite de preuve |
|---|---|---|
| [Émetteur](admission/source.go) | Signataire de laboratoire Ed25519, déclaration contenant sujet, état, version et date | La clé, la source et l’opérateur qui publie sont de confiance. La déclaration ne constitue pas un contrôle indépendant de la chaîne de fabrication de l’image |
| [Contrôleur](controller/README.md) | Collecteur ControlledEvidence existant puis évaluation, composition et politique TRG | Les règles ne sont pas réputées efficaces à la seule réponse du serveur API |
| [Admission](admission/guard.go) | AdmissionReview v1 sur le seul namespace protégé. Lecture directe de la filiation et de la génération appliquée | Une autorisation de création est instantanée. Une décision peut changer avant exécution |
| [Agent Linux](agent/README.md) | Lecture HTTPS API authentifiée, identité d’instance, liens et bail local par Pod | Les propriétaires du nœud, le runtime, le noyau et les administrateurs RBAC font partie de la base de confiance |
| [Sondes et vérifieur](verifier/README.md) | Deux sens, deux types de socket, témoins, rapprochement hors ligne des journaux, compteurs, source et runtime | Les sondes ne partagent pas les droits de modification. Les compteurs restent produits par le mécanisme testé |
| [Observation des processus](runtime/README.md) | Lectures Kubernetes, CRI, cgroups et processus sur les deux nœuds, jointure par UID et identifiants runtime | Une présence ou des ticks CPU ne suffisent pas à établir une réponse utile |
| [Supervision](monitoring/README.md) | Séries Prometheus agrégées, alertes et Grafana | Le diagnostic opérationnel ne remplace pas le rejeu privé |

### Décision, convergence et vérification

Le contrôleur compilé B/C emploie la vérification Ed25519 de l’opérateur, l’épinglage de clé, le contrôle du sujet, l’âge de la preuve et l’ordre des versions. Il ne valide pas dans cette expérience une attestation Sigstore, un SBOM, une vulnérabilité ou une disponibilité en production. L’API de la source est en HTTP interne, les déclarations sont signées. L’attaque par rétention, le déni de service et la compromission du signataire restent possibles. Le journal de version protège les décisions déjà vues sous l’hypothèse d’intégrité du stockage administratif. Une restauration complète d’un ancien état de l’API demanderait une autorité de monotonie externe.

Le contrôleur évalue un seul ArtifactTrustAssessment associé à un Deployment fixé et un digest de manifeste. Le marqueur de décision est indépendant de l’état du statut. La première écriture pousse l’ancre, puis le canal, les actions et leur résultat API. Un conflit suspend la progression et déclenche une nouvelle lecture. L’agent et l’admission consomment ce canal avec des comptes séparés. Uniquement TRUSTED, cohérent, appliqué, frais et lié à la bonne instance permet l’accès. Unknown, les états dégradés, la révocation ou une preuve insuffisante ne donnent pas droit à une ouverture. Un nouvel état TRUSTED ne relance jamais de lui-même un Deployment réduit à zéro. Le verdict indépendant reste hors du canal de commande.

Le [contrôle d’admission](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/) ne protège ni les objets déjà actifs ni le réseau du sandbox. En C seulement, un init local attend l’attestation de liaison et le refus initial. L’agent relit les propriétaires, la référence d’image et l’instance active avant d’ouvrir un bail. Il vérifie la portée et les identifiants sur chaque cycle. La lecture pollée d’une seconde ajoute un délai et dépend de l’API. Elle peut aussi rater des générations intermédiaires. Le vérifieur doit conserver cette lacune.

### Portée du noyau

Les hooks [cgroup_skb](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SKB/) visent les paquets des sockets anciennes et nouvelles. Le programme limite son effet aux cgroups de Pods protégés identifiés. Il contrôle l’ID du cgroup enfant et une échéance [CLOCK_BOOTTIME](https://docs.ebpf.io/linux/helper-function/bpf_ktime_get_boot_ns/) à chaque passage. Le démon remplace la valeur entière de la map par une mise à jour. Aucun programme Cilium n’est modifié. Une nouvelle décision ne neutralise pas [le refus explicite Cilium](https://docs.cilium.io/en/stable/security/policy/deny/). La portée sur les [connexions existantes](https://kubernetes.io/docs/concepts/services-networking/network-policies/#networkpolicy-s-impact-on-existing-connections) doit être mesurée pour chaque combinaison.

Le protocole vise IPv4/TCP direct entre Pods de laboratoire avec containerd, Linux amd64 et cgroups v2. Les conteneurs privilégiés, la sortie du cgroup, les connexions hôte, sidecars, IPv6, UDP, applications multi-conteneurs, autres CNI et nœuds physiques indépendants ne sont pas validés. Ni le contenu ni les entrées de fichier ne sont inspectés. L’épinglage des liens et la date du bail sont des mécanismes proposés. Leur survie et le refus sur un paquet réel après crash restent à démontrer. Un montage bpffs partagé et les capacités du démon sont des privilèges sensibles. Un observateur externe sur un autre domaine de confiance serait nécessaire contre un noyau compromis.

[Procédure d’installation conditionnelle et de retrait](deploy/README.md) · [Intégration API locale](integration/README.md) · [Recalculs historiques](analysis/other/README.md)
