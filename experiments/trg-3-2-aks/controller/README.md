# TRG 3.2 — décision persistante et contrôle d'admission

Cette surcouche est réservée à un digest dans un périmètre de laboratoire isolé. Elle emploie la source contrôlée Ed25519, le calcul de confiance, les politiques et les actions de 3.1. Elle ne donne aucune autorité au nom du Pod ou à une étiquette seule. Le contrôle des processus et des cgroups appartient à l'agent.

## Construction vérifiée

Depuis ce dossier sous Linux avec Go 1.27.5, Python 3, patch, sha256sum et le cache de modules Go déjà approvisionné, lancer `bash build.sh /chemin/vers/operator`. Un second argument facultatif indique un répertoire de sortie neuf. La source 3.1, son manifeste et les 28 entrées épinglées du module sont vérifiés avant la copie dans un répertoire temporaire privé. L'opérateur et le webhook historiques restent intacts. Le programme réexécute les tests de base puis les huit groupes de régression TRG32 dans la copie adaptée avant de compiler les deux exécutables. Aucun cluster requis.

Le contrôle hors ligne local a renvoyé 0. Empreintes Linux amd64, Go 1.27.5, CGO désactivé.

| Programme | SHA-256 |
| --- | --- |
| operator32 | fc7bdd8e63e88e4caecf46ae2955deeb45a7643f4d9dc0018780a9a2e3fbaf99 |
| admission32 | 2974bc73fdc43dd6f6e057d58166df1147a37fa23f8c1e996b928a9e35d5ff0a |

Les tests d'API utilisent des objets Kubernetes locaux. Ils couvrent interruption après écriture du journal, nouvelle instance du contrôleur, recréation de Deployment, erreurs 409/429/503, changement de portée, de clé, de contenu ou de génération, expiration, remplacement du journal, falsification et admission B/C. Ces tests ne qualifient ni un déploiement AKS ni un effet réseau. La variante P14 avec instrumentation et barrière ReplicaSet a sa propre empreinte.

## Contrat commun

Un gestionnaire de confiance provisionne une seule fois une ConfigMap externe sans propriétaire avec la seule donnée `bootstrap=trg32/v1`. Il épingle son UID après lecture. La ConfigMap survit à la suppression de Pods et à la recréation du Deployment. Les droits supplémentaires se limitent à get/update pour le contrôleur et get pour le webhook et l'agent, exclusivement sur ce nom dans le namespace du journal. Les workloads n'y accèdent pas. L'API Kubernetes protégée et l'exclusivité de cet écrivain font partie de la frontière de confiance. La copie du journal local de preuves ne remplace jamais sa lecture API.

Conserver les variables TRG31 du déploiement de référence. Ajouter les variables suivantes au contrôleur, à la source, à l'agent et au webhook.

* `TRG32_CLUSTER_UID` et `TRG32_NAMESPACE_UID` sont les UID respectifs de kube-system et du namespace protégé. Les relever via le contexte dédié, recontrôler à la reprise. Ils sont injectés par le déployeur de confiance. Les composants n'ont pas besoin de lister les namespaces.
* `TRG32_JOURNAL_NAMESPACE`, `TRG32_JOURNAL_NAME`, `TRG32_JOURNAL_UID` identifient le journal externe à la cible.
* `TRG32_PUBLIC_KEY_B64` et `TRG32_SOURCE_KEY_B64` sont deux clés publiques Ed25519 différentes en Base64 standard. La graine de décision de 32 octets est montée en lecture seule sous `/trg32-decision/seed` uniquement sur le contrôleur. La graine de source reste sur le signataire sous `/signer/seed`. Aucune clé privée dans l'image, les journaux ou les manifests publics.
* La source seule reçoit `TRG32_ASSESSMENT_UID` et `TRG32_WORKLOAD_UID`. Pour une recréation autorisée, vérifier les objets neufs à zéro réplique et émettre une nouvelle décision explicite. Aucun renouvellement automatique ne peut lever le retrait.

Le hash de portée est SHA-256 hex minuscule de `TRG32/scope/v1` suivi d'un LF et du JSON Go compact de fence32.Config, dans l'ordre des champs du type. La source authentifie le champ reason `TRG32/v1:<scopeHash>:<UID ATA>:<UID Deployment>:<grant|renew|revoke>`. Le collecteur réel vérifie les octets et la clé épinglée avant le rappel OnIntent. Le moteur applique ses règles de fraîcheur et conserve un retrait devant toute preuve absente, périmée ou contradictoire. Le versionnement et la date signée doivent tous deux progresser. Un renouvellement exige une autorisation courante non expirée. Un nouveau retrait n'a aucune échéance de levée automatique.

Le journal externe porte exactement `record` et `signature`. La signature Base64 Ed25519 couvre `TRG32/decision/v1`, LF, le hash de portée, LF puis les octets UTF-8 exacts du record 3.1, sans LF supplémentaire. La jointure avec l'agent utilise la génération et le SHA-256 hex des seuls octets du record. Le champ Digest interne correspond à la preuve signée. Le digest d'image se trouve dans Binding.Image. Vérifier les deux séparément.

Un compare-and-swap basé sur resourceVersion précède l'ancre 3.1, le canal et l'action. Le marqueur trg31_decision précède la tentative d'écriture. L'événement trg32_journal_commit encadre la persistance entre pre et post, chacun sous la forme [monotone_avant_ns, UTC_ns, monotone_après_ns]. Garder les événements en privé. Une réponse perdue peut rendre la chronologie indéterminée malgré une décision durable. Une interruption entre ces deux écritures rend les lecteurs non concordants et bloque toute nouvelle autorisation. La boucle relit l'état signé et ne remonte jamais à la génération antérieure. Un journal absent ou d'UID différent ne peut pas être réinitialisé par le contrôleur. Tout changement d'identité avec état local résiduel empêche l'adoption de cet état. Après recréation propre et attestée, un retrait reste en vigueur et une ancienne permission est remplacée par Unknown.

Le webhook conserve les contrôles de 3.1 sur le seul namespace trg31-protected. Il ajoute deux lectures du journal, l'accord avec les UID vivants et l'ancre, une signature valide et une durée restante strictement supérieure à 5 ms sur une autorisation de 12 s au plus. Une mise à jour purement descriptive d'un Pod existant reste possible selon les garde-fous 3.1. Le droit d'admettre ne confère pas d'accès réseau. L'agent C contrôle séparément le rattachement au Pod UID, CID, cgroup, boot et nœud. Le journal reste indépendant de cette autorisation temporaire.

## Limites

Une dernière lecture n'est pas une transaction distribuée avec le noyau. La propagation et l'expiration locales restent à mesurer. La signature seule ne protège pas du retour complet du cluster et de tous ses journaux à un ancien instantané par un administrateur privilégié. Un tel événement exige une nouvelle qualification et un contrôle externe de la génération. Si une identité, une empreinte, une clé ou une borne temporelle ne concorde plus, conserver le refus, préserver les reçus et interrompre les autorisations. Ne jamais réinstaller un contrôleur 3.1 seul sur une cible révoquée dont il ignorerait le journal.
