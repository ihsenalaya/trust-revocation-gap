# Troisième chemin HTTP04, politique Kubernetes et eBPF

Cet essai complémentaire garde la même source contrôlée signée, le journal CAS 3.2, l'image HTTP04, les quatre flux, la position réseau et les temporisations de la [paire sans filtre et eBPF seul](../README.md). Il exige trois acquisitions distinctes. Les noms techniques des Pods et du journal du bras eBPF sont imposés par l'image. Le suffixe de campagne `-c`, de nouveaux UID, de nouvelles clés et les empreintes des deux sauvegardes distinguent le troisième essai. Aucune de ces observations n'entre dans les totaux d'une autre série.

## Différences avec le bras eBPF seul

- L'opérateur de [pilot/scoped](../../scoped/render.py) remplace l'image de décision seule. Le digest de `trg/d32-control` est `sha256:c867f1bce559d8b70dbf71c9bc2f0c23b03b7c4662d06a11e18ef966129a7787`. Les autres images conservent leurs digests. Le rôle du contrôleur retrouve exclusivement les deux règles Kubernetes d'origine pour les NetworkPolicies dans `trg31-hc-a`. Kubernetes ne borne pas CREATE par nom. GET, UPDATE et DELETE sont limités à `trustgap-quarantine-target`.
- Le contrôleur vérifie les propriétaires avant l'action, crée la politique interdisant ingress et egress sur `trg31.io/target=target`, ancre son UID et vérifie l'objet. La livraison locale de la décision attend l'état opérationnel `applied`. Cette attente peut influer sur le délai d'activation eBPF. La série eBPF seule utilise le canal `pending` prévu pour la publication du retrait sans création de politique. Le retrait de politique suit la réautorisation explicite, avec préconditions UID et resourceVersion appliquées par l'opérateur.
- Une LIST serveur des Pods fournit la version de départ du watch par sélecteur. Le lecteur exige un seul Pod, le même UID, aucune entrée concurrente et des inventaires cohérents avant, pendant et après. Il vérifie l'unique couple ADDED puis DELETED de la politique, son identité, son propriétaire, sa spécification, l'ancre et les deux états opérationnels. Les contrôles contre d'autres filtres restent actifs. Aucune demande de changement n'est envoyée à NeuVector, aucun objet Cilium n'est modifié directement.

## Exécution et vérification privées

Reprendre le même environnement contrôlé que la paire de base, en particulier le même mode d'observation. Attendre la sauvegarde, le retrait vérifié et la libération des noms de la qualification qui occupait cet identifiant. Refuser toute concurrence. Utiliser uniquement le créneau du bras eBPF dans la paire de référence.

```bash
python3 -I -B test_combined.py
python3 -I -B build.py --run nv32h-01-1 --nodes "$node0" "$node1" \
  --registry "$registry" --campaign contrast-01-c --observer absent --out "$third"
```

Le test hors ligne utilise Python avec cryptography, bash et jq. Sur le même hôte de commande privé, appliquer la procédure de la paire avec les nouveaux fichiers et le reçu de qualification du même nœud. Utiliser `bash run.sh case.json "$leaf" dry` puis `bash run.sh case.json "$leaf" execute` après validation du rendu. Le mode `passive` exige le pont valide et les contrôles de disponibilité pendant tout le créneau. Après archivage et relecture des deux copies avec `fetch.py`, vérifier les preuves hors ligne.

```bash
python3 -I -B review_combined.py --aks "$aks31" "$third/dual.json"
python3 -I -B review_combined.py --aks "$aks31" "$first/dual.json" "$second/dual.json" "$third/dual.json"
```

Le premier appel valide les preuves sans publier de valeur isolée. Le second contrôle la paire d'origine et compare les conditions partagées. Il exclut les chevauchements, les identités réutilisées et les variations de placement, d'images de charge ou d'instrumentation communes. Le code 3 refuse les preuves insuffisantes. Le code 0 atteste uniquement l'aboutissement du calcul. Conserver les acquisitions interrompues. Si la NetworkPolicy ne disparaît pas après restauration, la procédure de retrait de référence refuse de retirer l'assessment. Examiner les preuves et les UID avant toute action ultérieure. Aucun effacement de politique par le collecteur.

## Portée

`combined_network` mesure la fermeture observée puis la récupération. Le verdict du filtre local reste distinct et nécessite également des compteurs de refus en hausse. La politique Kubernetes peut bloquer avant le hook local, auquel cas l'effet individuel du filtre reste indéterminé. Les différences de succès portent sur les 240 créneaux sous retrait. La paire initiale reste nécessaire pour estimer la contribution du chemin eBPF proprement dit. La comparaison avec le combiné inclut l'opérateur, son délai de confirmation API et les lectures supplémentaires. Elle ne répartit pas causalement les rejets entre deux mécanismes. Les captures n'établissent ni le temps de programmation du datapath ni une propriété sur les sessions TCP persistantes.

## Incident de validation sur AKS

Le 31 décembre 2026, le retrait puis la réautorisation ont été émis. Les deux copies de la capture ont été relues. Le lecteur du bras combiné a rejeté le rapprochement temporel avec le motif `offset` (code 3). La limite préexistante de 5 ms sur les échanges entre les deux nœuds reste applicable. La faible variation de chaque horloge locale ne garantit pas leur accord. Cette tentative n'entre dans aucune estimation de délai ou d'effet causal. Une nouvelle observation courte après l'incident ne valide pas rétroactivement les échanges du bras.

Après le retour explicite, la règle expérimentale avait disparu. À la fin des renouvellements, une autre règle s'est appliquée à l'état `Unknown`. Le retrait ordinaire du bras à décision seule s'est arrêté devant cette règle. L'opérateur et la cible étaient déjà supprimés. Le relevé terminal a été vérifié en double. [Le lecteur](expired.py) a contrôlé la signature de la décision, les liaisons, le propriétaire et la spécification de cette seconde règle. Les UID des deux règles sont distincts.

[La procédure de fin](expired.sh) s'applique à cette seule qualification combinée. Elle compare à nouveau les deux empreintes du relevé et vérifie l'absence de cible. Elle retire uniquement l'évaluation du laboratoire par UID et version de ressource. La disparition du dépendant par Kubernetes, puis celle du journal temporaire après sa double sauvegarde, ont été contrôlées. Aucun droit de retrait de politique n'a été ajouté au collecteur.
