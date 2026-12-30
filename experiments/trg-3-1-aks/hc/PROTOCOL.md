# HC · P5 sur AKS, continuation des rangs 2 à 4

Le traitement reste AKS-3.1-multi de la famille historique_31. Le registre de référence et la règle de mesure de la [première paire](../h31/PROTOCOL.md) sont inchangés. Le résultat r01 de H31 sur les deux comptes a été rejoué avant cet avenant. Il sert exclusivement d'ancre de reprise. Aucune qualification P5 distincte ni dépendance à AP203.

| Rang | Paire historique | Premier bras | Second bras | Chauffe (ms) |
|---|---|---|---|---:|
| 2 | p5v3-120-23 | hcu02 · PeriodicUniform | hca02 · Adaptive | 3635 |
| 3 | p5v3-120-25 | hcu03 · PeriodicUniform | hca03 · Adaptive | 1751 |
| 4 | p5v3-120-26 | hca04 · Adaptive | hcu04 · PeriodicUniform | 2161 |

Une seule acquisition active. Six unités principales sur 420 prévues dans cette tranche, chacune avec douze changements signés, quatre par classe. La fenêtre nominale est de 72 s après la chauffe. Les paramètres des deux bras de chaque paire dérivent de la même ligne de stimulus. Budget 120 GET/min, τ Uniform 6 s, Adaptive 9 s. Pas de limiteur global ajouté. Un écart individuel n'établit pas à lui seul un échec du budget agrégé. Conserver coût nominal, coût entre relevés, erreurs et censures. Pas d'exclusion selon le sens de l'effet.

## Instrument et intégrité

Images ACR sous [empreintes](images.json). Les cibles inertes restent identiques au sein du lot. Chaque bras dispose d'un nouveau processus, d'une nouvelle source et d'évaluations dédiées au rang. Le client de lecture TRG résout la ConfigMap immuable du rang sous contrôle d'UID. Ce changement de configuration est une strate instrumentale distincte de H31. Les identifiants techniques pilot et P5_IMAGE désignent le conteneur de mesure.

Exiger pour chaque paire 481 lectures à 250 ms sur 120 s et une amplitude de 5 ms au plus, puis le contrôle continu. Les fichiers d'ouverture, plans, horloges, bras, segments et reçus sont écrits et relus sur deux stockages privés. Le lecteur indépendant contrôle le plan source, les clés publiques et signatures, processus, statuts, compteurs, classes, fenêtres et observations. Une lacune reste visible. Aucun résultat n'est validé par le seul état d'un Job.

## Exécution unique

La Logic App externe n'observe que la cible et les deux reçus intermédiaires autorisés. Elle vérifie la progression chaque minute. L'orchestrateur vérifie les deux copies et ferme à la fin du troisième rang de la tranche ou sur incident. Limites de 15 minutes sans avancement, 32 minutes après disponibilité et 44 minutes après l'ouverture de la fenêtre. La commande de démarrage n'est autorisée qu'après contrôle d'absence de concurrence et du délai depuis l'arrêt antérieur. Les paramètres de publication du runbook Azure sont enregistrés [ici](publication.json). La publication du code ne constitue pas un lancement d'essai.

Les opérations de lecture en environnement de contrôle autorisé sont `./hc/status.ps1`, `./hc/receipt.ps1 -Rank 2` et, après le rejeu privé, `./hc/review.ps1 -Action Read`. Les scripts de création et d'armement sont à usage unique et ne doivent pas être relancés pour reproduire des résultats publiés.
