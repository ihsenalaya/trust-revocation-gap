# NeuVector 5.7.0 sur le banc temporaire

Le [contrôleur](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/controller.go#L509-L575) vérifie deux Roles et leurs RoleBindings avant l’ouverture du serveur de disponibilité. Il recommence toutes les cinq secondes. Le rôle initial `nv32-secret` reste intact. Le script ajoute les quatre objets nominatifs [attendus](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/resource/kubernetes_resource.go#L119-L122), sans toucher aux ClusterRoles.

Dans le seul namespace dédié `trg32-nv`, `neuvector-binding-secret` donne lecture, liste et surveillance des secrets aux comptes controller et enforcer. `neuvector-binding-secret-controller` donne création et modification au seul controller. Ces droits concernent **tous** les secrets du namespace, conformément aux [règles du contrôleur](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/resource/kubernetes_rbac.go#L297-L318). Ne placer aucun autre secret dans ce périmètre. Aucun scanner ni adaptateur de registre ne doit y être déployé. Les [comptes absents](https://github.com/neuvector/neuvector/blob/v5.7.0/controller/resource/kubernetes_resource.go#L2418-L2439) ne nécessitent aucune liaison.

Réutiliser le rendu privé et les arguments de `remove.sh` dans le même contexte dédié. `nsUID` est l’UID enregistré par `install.sh`. Le rendu et les UID restent privés.

```sh
set -eu
NV_BINDINGS=apply sh bindings.sh nv.json "$kubeUID" "$sha" "$nsUID"
NV_BINDINGS=check sh bindings.sh nv.json "$kubeUID" "$sha" "$nsUID"
```

Le succès atteste les quatre objets RBAC. Confirmer ensuite la disponibilité réelle du contrôleur et la visibilité des agents avant toute mesure.

### Retrait

Après restauration des cibles, arrêt des essais et vérification des preuves, retirer ces quatre objets **avant** le retrait général. L’inventaire final de `remove.sh` exige leur absence.

```sh
set -eu
NV_BINDINGS=remove sh bindings.sh nv.json "$kubeUID" "$sha" "$nsUID"
sh remove.sh nv.json "$kubeUID" "$sha" "$nsUID"
```

Le script contrôle chaque objet existant avant la première mutation. Il exige l'étiquette de l'installation, l'annotation de l'UID du namespace, la marque de version et les règles ou sujets exacts. La suppression des liaisons précède celle des rôles et exige l'UID et la resourceVersion lus. Toute divergence impose un examen avant de continuer. Les objets déjà absents ne sont pas recréés lors du retrait.
