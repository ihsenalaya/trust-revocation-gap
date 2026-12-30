# Qualification des hooks, sans trafic applicatif

Une tentative par nœud, hors des 88, dans un Pod sans jeton ni montage hôte, sous le profil seccomp RuntimeDefault avec BPF et NET_ADMIN uniquement. L'exécutable s'arrête s'il ne voit pas un cgroup v2 privé, sans descendants et sans autre processus, ou si le montage ou le chargement est incompatible. Aucun accès à bpffs ni aux objets Cilium. Les liens ne sont pas épinglés. La fermeture des descripteurs de ce seul processus les libère.

L'objet [3.1](../../trg-3-1-ebpf-enforcement/lecture/agent/guard.c) est repris à l'identique depuis l'image du laboratoire par digest. La qualification exige deux liens de type cgroup_skb dont l'ID cgroup retourné par le noyau égale l'inode observé. Aucune inférence sur une communication, un bail ou un redémarrage depuis ce résultat.

Construction sous Linux amd64 dans le registre du laboratoire. Placer les deux fichiers go.mod et go.sum de l'agent 3.1 dans un contexte neuf avec Dockerfile et main.go. Fournir REGISTRY au build. Image de qualification ACR dd2n par digest épinglé dans [check.sh](check.sh), ELF SHA-256 `e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd`, exécutable `292868263735fe82fbaa77618f4455ace04973d7a4b857f793c33d3018e1735f`.

Depuis le contexte privé, avec KUBE_SYSTEM_UID, NODE_UID et BOOT_ID issus de l'inventaire vérifié, utiliser `bash check.sh trg32-leaf-a-01 "$NODE" "$REGISTRY" dry` dans un répertoire neuf puis le mode `execute` hors de toute mesure. Réserver `b` au second nœud. La sortie complète reste privée. Exiger les deux lectures de sauvegarde avant tout retrait de Pod par UID.

## Reprise technique 02

La première acquisition sur les deux nœuds conserve le refus `wrong attachment` au contrôle ingress. Dans [RawLink.Info v0.22.0](https://github.com/cilium/ebpf/blob/v0.22.0/link/link.go), les champs génériques sont accompagnés d'une extension nulle. L'absence de métadonnée dans cette lecture ne démontre ni une erreur de cgroup ni un blocage de paquets.

La nouvelle image sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc issue de dd2v vérifie le même objet ELF sur le même descripteur dupliqué. Le lecteur typé obtenu avec NewFromFD conserve l'ID de lien et de programme, vérifie le type, le sens et l'identité du cgroup sur chacun des deux liens. Aucun repli sur un autre hook. La sonde de trafic applique les mêmes vérifications. Exiger aussi NS_UID pour trg31-hc-a. Utiliser le suffixe 02 pour les deux nouvelles acquisitions. Les mesures de la première tentative restent archivées séparément.
