# P3 sur AKS, reprise de réconciliation instrumentée

## Portée

Les deux contrôles supplémentaires reprennent les rangs 15 puis 17, soit `p3-01-80-1` et `p3-02-80-1`. Une vague isolée par tentative, 80 cibles, un seul traitement métier en vol, dans `trg31-hc-a`. Le sélecteur d’inventaire exige `pr-15-00` à `pr-15-79` ou `pr-17-00` à `pr-17-79`. Le stockage emploie le préfixe `d32p3r`. Les archives et verdicts des deux séries antérieures demeurent inchangés.

Le cas motivant ce contrôle est le créneau 27 du rang 17. Une éviction acceptée et le GET nominatif 404 n’ont pas suffi à faire aboutir le traitement. Une reprise à 250 ms a été demandée. L’absence de seconde exécution dans la fenêtre est compatible avec l’ordre de la file précédente. Elle ne permet pas de choisir une cause particulière de rejet dans la relecture des ReplicaSets et des Pods.

## Choix opérationnels

- La préparation et la barrière de renouvellement gardent l’ordonnancement antérieur. Après libération, chaque créneau reste dans une seule file logique. Les échéances, le délai de reprise de 250, 500 puis 1 000 ms et la temporisation de 15 s après épuisement sont conservés. Quand les deux files ont du travail prêt, le répartiteur alterne entre une reprise et un contrôle ordinaire, en gardant la priorité à l’échéance la plus ancienne dans chaque file. La file ordinaire contient les cibles encore à révoquer et les vérifications périodiques. Le délai demandé est une date d’éligibilité. La durée du traitement en cours et les autres reprises peuvent augmenter le temps d’attente réel.
- Deux GET indépendants au plus partent ensemble dans une même lecture d’identité. Le lecteur attend les réponses ATA et Deployment, puis celles de l’ancre et du canal, avant de poursuivre. Tous utilisent le limiteur existant de 40 requêtes/s et de capacité initiale 60. Les lectures ReplicaSets puis Pods, les contrôles d’identité avant action, les validations postérieures aux 201/409, les écritures et le nombre de réconciliations ne changent pas.
- La première création d’une interdiction sans UID de politique épinglé est un POST de création au nom exact, lorsque le retrait avec éviction a déjà publié le canal `pending`. Une ressource préexistante ne peut pas être modifiée par ce POST. Une réponse AlreadyExists n’accorde aucune confirmation. Le GET de contrôle reste obligatoire et exige le bon propriétaire, les étiquettes, la spécification et, si la création a réussi, l’UID renvoyé. Le chemin avec UID connu conserve aussi le GET préalable. Une politique étrangère n’est jamais mise à jour ou supprimée par ce raccourci. Le gain potentiel est un GET d’absence par première création admissible, à vérifier sur la trace.
- Les confirmations couvrent chaque écriture du canal logique. Une écriture sans changement n’est pas reproduite. Les confirmations passent par la réponse de l’API typée et par le code réel du transport. Une erreur, une réponse étrangère ou une version non renouvelée ne confirme rien. Les horloges avant/après encadrent l’appel avec deux lectures monotones autour de l’UTC. Le vérificateur doit rapprocher la version, l’identité et les données de l’écriture de celles effectivement relues dans la LIST, puis comparer leurs bornes temporelles en conservant la marge d’horloge.

## Traces et limites

L’événement `trg31_multi_dispatch` indique `lane`, `retry_ready` et `retry_of`. Le premier champ distingue `normal` et `retry`. Le deuxième donne le nombre de reprises échues et non engagées avant sélection. Le troisième contient l’identifiant du traitement précédent en erreur ou une chaîne vide pour une première tentative. Comparer les temps d’attente par file et compter également les reprises devenues éligibles mais non observées avant la fin. Un traitement achevé après l’horizon ne change pas la couverture à l’horizon.

L’événement `trg31_multi_end` conserve le résultat et l’échéance. `stage` et `reason` identifient la phase et la classe du défaut, notamment `cohort_read` et `cohort_visible`. Les causes non classées restent génériques. Les tentatives terminées en erreur restent dans les traces, y compris si une reprise aboutit.

L’événement `trg31_multi_confirm` relie `slot`, `request_id`, `method`, `code`, `before`, `after`, `clock`, `confirmed`, `reason`, `name`, `uid`, `rv` et `data`. Les renouvellements ont le même identifiant de préparation que la lecture source. Les données de réponse sont omises en cas d’erreur. Les traces restent privées. Ces mesures concernent les confirmations de l’API. Toute conclusion sur l’arrêt Linux ou l’accessibilité réseau exige des observations distinctes.

## Reproduction hors cluster

Depuis ce dossier, définir `AKS31` sur les sources AKS 3.1 et `OPERATOR` sur l’opérateur original épinglé. Utiliser Linux avec Go 1.27.5, la commande patch et les modules déjà en cache.

```sh
python3 -I -B test_retry.py --aks-root "$AKS31" "$OPERATOR"
python3 -I -B context_retry.py --aks-root "$AKS31" --dest "$CONTEXTE_NEUF"
```

Le test reprend la construction locale de P3 3.2, vérifie les empreintes des sources initiales et compile le module dans un répertoire temporaire. Il teste la file, la filiation des traitements, la conservation des deux réponses concurrentes, les refus d’identité, la réponse réelle du client Kubernetes avec un transport de test sans réseau, la non-modification d’une politique étrangère et les contrôles antérieurs d’éviction. Ces tests constituent des vérifications logicielles. Ils ne mesurent aucune vague AKS.

Le générateur exige le contexte parent de SHA-256 `872c75c72d9846dd26a0e04c012e5755cfe69d38cf2d6731a86911ce8fd68c14`. Il construit le Dockerfile à partir de la chaîne Go 3.2, de l’image d’exécution dd2u `trg/d32-p3@sha256:59baff2711820b22957948b7f4375a2c38741a805ac7f6118d1d928568307441` et de [la monture de confirmation](../confirmation/mount.py). L’empreinte du contexte résultant est `3a526e0bd39a09838c5a264f7f2b27e219b79a90b7a21ab82fe025a8b5517c28`. Seul l’opérateur du banc autorisé lance la construction ACR et relève les empreintes de l’image et du binaire produits.

```sh
az acr build --registry "$ACR" --platform linux/amd64 --build-arg "REGISTRY=$REGISTRY" \
  --file Dockerfile --image trg/d32-p3r:r1 "$CONTEXTE_NEUF"
```

Le [lecteur indépendant](../confirmation/confirm.py) reconstruit les preuves à partir des deux sauvegardes. Les conditions de temps précédentes restent publiables séparément. Les deux vagues sont sélectionnées sur incident, avec plusieurs modifications instrumentales simultanées. Elles ne suffisent pas à attribuer un gain au seul ordonnancement.
