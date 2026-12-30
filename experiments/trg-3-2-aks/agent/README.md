# Agent de confinement TRG 3.2, bras C

**Résultat du contrôle logiciel.** Deux constructions Linux amd64 dans des répertoires neufs donnent les mêmes octets. Les 23 tests Go de premier niveau passent, dont 11 hérités de 3.1, 2 tests de liaison avec la décision 3.2 et 10 groupes sur le journal et les reprises. Le test C natif et `go vet` passent. La construction ne charge aucun programme dans le noyau. La capacité du noyau AKS, l'efficacité sur le trafic réel, les permissions du déploiement, la récupération après panne et le délai de propagation exigent leurs propres preuves.

## Reproduire sans le cluster

Depuis ce dossier, avec les modules Go déjà vérifiés en cache, employer un dossier privé neuf hors du dépôt. Le script contrôle le SHA-256 du manifeste de [3.1 au commit de référence](https://github.com/ihsenalaya/trust-revocation-gap/tree/43d634712d43c98496d2c5de936039fbc6f59028/experiments/trg-3-1-ebpf-enforcement/lecture/agent), ses 14 entrées agent et la [bibliothèque de décision commune](../controller/fence32/fence.go). Il refuse un dossier de destination existant ou une substitution ambiguë, puis produit une copie indépendante et son manifeste. En extraction partielle, indiquer `--lecture /chemin/vers/lecture` avec le manifeste et les sources de référence. L'original reste intact.

```sh
set -eu
umask 077
export CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local
export CLANG=clang-15
export PATH="$(go env GOROOT)/bin:$PATH"
out=$(mktemp -d)
python3 -I -B assemble.py "$out/src"
(
  cd "$out/src"
  sha256sum --quiet -c SHA256SUMS
  sh build.sh "$out/bin"
  go vet -buildvcs=false -mod=readonly ./...
)
sha256sum "$out/src/SHA256SUMS" "$out/bin/trg-agent" "$out/bin/trg31.o"
```

Versions contrôlées sous Linux x86_64, Go 1.27.5, Clang Ubuntu 15.0.7, GCC 11.4.0, Python 3.10.12, cilium/ebpf v0.22.0 et x/sys v0.43.0. Les deux sorties ont été comparées par `cmp`.

| Objet | SHA-256 |
| --- | --- |
| Manifeste du parent | `ab1805ff64697c4d782206bfa5f1c3568e38ebadd961237dd87e6c110ff6cc73` |
| controller/fence32/fence.go | `d566efa189eb866206d0148f6887dde636ae67c44009ef6b0464c52721b7f3b6` |
| Manifeste du module dérivé | `396ae4bc3d840146e87bcb5bcd956450359a65ef1250e311c823fe38c7c04237` |
| trg-agent | `abc21d6569595309d7b1e0d9fb941c3c4dca153d80ce02130b9f40aaff60b7f8` |
| trg31.o, nouveau contenu 3.2 sous le nom de montage d'origine | `abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c` |

## Chemin décision et confinement

1. L'agent relit le [journal signé du contrôleur](../controller/README.md) avant et après les lectures 3.1 de l'évaluation, de la décision et de l'ancre. Les deux lectures du journal exigent le même UID, la même resourceVersion opaque et les mêmes données. Le corps signé doit correspondre octet par octet à celui de l'ancre. Un retrait authentifié fait progresser immédiatement le plancher durable de refus, même si la publication locale de l'ancre échoue. Cette voie ne donne aucun droit de communication.
2. Le plancher signé est commun aux Pods et aux exécutions du même périmètre sur ce nœud. Les tests reproduisent un contre-exemple logiciel. Une approbation 3.1 ancienne présentée seule à un Pod neuf passe le contrôle local par Pod. Après un retrait enregistré, le contrôle 3.2 refuse cette même approbation, y compris au redémarrage. Un redémarrage requiert une génération d'autorisation strictement supérieure. Un changement d'identité du Deployment ou de l'évaluation exige d'abord un état signé de refus sur cette nouvelle identité puis une autorisation fraîche. Ce choix peut prolonger une indisponibilité, notamment si l'agent manque la transition de refus.
3. Chaque nouveau Pod traverse l'init contrôlé. Le programme confirme UID, propriétaire ReplicaSet et Deployment, digest, CID containerd et cgroups réellement peuplés. La première permission reste fermée. Le marqueur d'init est publié seulement après contrôle des deux liens, relecture du refus et émission du reçu. Un changement de CID ou de cgroup ne transfère pas la permission. L'attachement vise le parent du Pod, l'autorisation concerne le seul cgroup enfant de l'application.
4. Chaque passage dans [cgroup_skb ingress ou egress](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SKB/) consulte la permission, y compris pour des données d'une connexion ouverte. Le code exige en outre une permission non en attente, deux cgroups distincts, un ordre temporel valide et un bail borné. Le noyau consulte CLOCK_BOOTTIME, incluant la suspension. La limite reste de 12 s au maximum depuis la décision, avec déduction prudente des 5 ms d'incertitude autorisée au calcul local. Une nouvelle lecture du même enregistrement ne prolonge jamais le bail. L'expiration est testée au prochain paquet, sans réveil périodique ni sonde du processus.
5. Le [remplacement d'une entrée HASH](https://docs.kernel.org/bpf/map_hash.html) est atomique par Pod. Une relecture vérifie la valeur et les liens avant émission du reçu. Les Pods et les nœuds ne basculent pas atomiquement ensemble. Lors d'un retrait, les autres permissions du même périmètre local sont également fermées. Un arrêt brutal entre opérations peut laisser l'ancien bail actif jusqu'à son échéance. Le contrôle par paquets ne retire pas les octets déjà remis à l'application.

## Intégration dans le laboratoire

Conserver le [contrat des variables et montages 3.1](../../trg-3-1-ebpf-enforcement/lecture/agent/README.md) avec le backend C, l'init, les digests et les chemins `/trg-agent`, `/trg31.o`, `/host/cgroup`, `/gates`. Les seuls objets BPF modifiables appartiennent à cette expérience sous `/sys/fs/bpf/trg32`. L'objet ELF est épinglé par son empreinte dans le démon. Réserver un répertoire de marqueurs propre au déploiement. Conserver les liens 3.1 antérieurs et ne jamais tenter de les reprendre comme liens 3.2. Aucun accès aux maps de Cilium. Les commandes `run`, `observe <uid> [stream]` et `retire <pod-uid> <namespace-uid>` conservent leurs rôles. Le retrait exige la preuve d'absence et des liens détachés de cette instance.

Ajouter les sept paramètres partagés du contrôleur, soit `TRG32_CLUSTER_UID`, `TRG32_NAMESPACE_UID`, `TRG32_JOURNAL_NAMESPACE`, `TRG32_JOURNAL_NAME`, `TRG32_JOURNAL_UID`, `TRG32_PUBLIC_KEY_B64` et `TRG32_SOURCE_KEY_B64`. Le déployeur de confiance recontrôle les UID du cluster et du namespace. Au-delà des droits 3.1, seul `get` sur la ConfigMap nommée du journal, via une Role et une RoleBinding limitées à cet objet et au compte de l'agent, est requis. Aucune écriture Kubernetes de l'agent.

| Entrée de run | Contrat |
| --- | --- |
| TRG32_RUN | Identifiant unique de l'essai, 1 à 128 caractères alphanumériques, point, tiret ou souligné, premier caractère alphanumérique |
| TRG32_KEY_ID | SHA-256 hex minuscule de la clé publique Ed25519 brute de l'agent, épinglée hors de ses propres rapports |
| /var/run/trg32/ed25519.seed | Graine privée de 32 octets, Secret en lecture seule, root 0400. Clé distincte de celles du contrôleur et de la source. Aucune clé chez l'observateur ou l'application |
| /var/lib/trg32 | Volume local dédié de reprise, root 0700, persistant sur le nœud, hors overlay et tmpfs. TRG32_STATE_DIR peut rester absent. Le processus verrouille le sous-répertoire du périmètre |

La commande `observe` ouvre les maps en lecture seule. Elle n'a pas accès à la clé et produit une observation indépendante non signée. Les lectures d'API et le délai d'une seconde entre cycles restent ceux d'une boucle séquentielle. La détection et la vitesse de propagation sont à mesurer. La cible de 1 s ne découle pas de cette cadence.

## Reçus et relecture

Une observation est signée à chaque application et relecture en mode `run`. Ce choix évite que des mises à jour successives disparaissent entre deux rapports périodiques, limite signalée dans [RuntimeGuard](https://github.com/ihsenalaya/runtimeguard/blob/0692cde338d7b581f6e80d60eb7f8129573cd0d9/README.md). Le journal local est privé. Les preuves exportées doivent être pseudonymisées séparément, sans prétendre qu'une signature sur le contenu d'origine authentifie une réécriture.

- L'enveloppe JSONL expose `schema=trg32-agent/v1`, `key_id`, `payload` et `signature`. Les deux derniers champs sont encodés en Base64 standard. La signature Ed25519 couvre directement les octets UTF-8 du corps décodé. Le lecteur doit épingler l'autorité hors du journal et vérifier la concordance du schéma et de la clé à l'intérieur et à l'extérieur.
- `run`, `scope_sha256`, `node`, `index`, `prev_sha256` forment la chaîne. Le premier index vaut 1 et son prédécesseur 64 zéros. Ensuite le hash couvre l'enveloppe précédente exacte sans LF. `session` et `seq` changent à la reprise. Le numéro durable continue. Les fichiers `*.report` sont créés sans écrasement puis synchronisés. Une tête signée par run détecte la perte de la fin de chaîne. Après un crash, une seule entrée consécutive, signée, déjà durable mais encore absente de la tête peut être reprise. La sortie standard intervient après ces écritures.
- Établir la jointure par `generation`, `record_sha256` du seul record authentifié, `assessment_uid`, `workload_uid`, `anchor_uid`, `decision_uid`, `pod_uid`, nœud, boot, `cgroup_id`, `app_cgroup_id`, `runtime_sha256`, image et `object_sha256`. Le hash du runtime reste celui du CID containerd complet encodé en chaîne JSON Go. `proof_sha256` garde la liaison composite de 3.1. Une chaîne vide pour `record_sha256` signale une décision non rattachée. Le refus initial de l'init est de génération 0.
- Les bornes `requested_mono_ns` et `received_mono_ns` englobent les lectures. `active_lo_ns` et `active_hi_ns` encadrent une écriture et sa relecture si `updated=true`. Une observation sans mutation n'est pas une nouvelle date d'activation. `mono_lo_ns`, `utc_ns`, `mono_hi_ns` bornent le repère UTC. `deadline_boot_ns` relève de BOOTTIME. Ne comparer des horloges monotones que dans le même domaine et le même boot.
- Les champs directionnels `pass`, `drops`, `syn_drops`, `payload_drops` et `unclassified_drops` portent les préfixes `ingress_` et `egress_`. Ils sont cumulatifs. Le classement inspecte les en-têtes IPv4/TCP sans conserver de contenu. Les lectures des compteurs ne sont pas un instantané transactionnel. Une variation ne prouve pas l'issue d'une requête particulière.

## Limites de preuve

Le contenu signé est une déclaration locale de l'agent. Le vérifieur doit confronter les sondes applicatives neuves et persistantes dans les deux sens, le témoin autorisé, l'admission et l'observateur en lecture seule. Un trou, un compteur réinitialisé, une identité divergente, une lecture incomplète ou un événement d'application absent rendent le critère associé indéterminé. Un succès interdit établi reste un échec.

La mise à jour noyau et la preuve durable ne partagent aucune transaction. Sur erreur d'écriture ou de rapport, le processus tente le refus de sécurité et ne publie pas de réussite. En cas d'arrêt brutal, de blocage de sortie, d'inaccessibilité des liens ou de perte du nœud, seule l'échéance locale borne une ancienne autorisation tant que les liens subsistent. Conserver les reçus sur une seconde copie indépendante. La perte ou la restauration globale de l'état du nœud et du journal signé par une autorité privilégiée exige une vérification externe. Sur un autre nœud, le journal signé du contrôleur demeure indispensable. Les compteurs et l'expiration ne prouvent ni l'arrêt Linux ni une absence universelle de trafic.
