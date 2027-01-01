# Privilèges nécessaires à l'agent sur le nœud AKS (noyau 6.8.0-1077-azure)

Même programme, même objet `trg31.o` que l'image de l'agent, Pod de diagnostic sur le nœud de Blue.

| Capacités du conteneur | Chargement du filtre | Relecture du programme attaché |
|---|---|---|
| BPF, NET_ADMIN (rendu du protocole) | refusé par le vérificateur : `R5 invalid mem access 'scalar'` | non atteinte |
| + PERFMON | réussi | `get program by id: operation not permitted` |
| + PERFMON, SYS_ADMIN | réussi | réussie |

Le conteneur de l'agent demande en plus un profil AppArmor `Unconfined` : le profil `cri-containerd.apparmor.d` d'AKS interdit d'écrire dans `/sys/fs/bpf`.
