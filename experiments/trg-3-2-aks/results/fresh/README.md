# TCP sur AKS · contrôle fresh-1 du 31 décembre 2026

**Aucune des 118 trames différées livrées n’a déclenché d’opération. La reprise intégrale échoue.** Un contrôle de chaque version sur chacun des deux nœuds, six flux par contrôle, 80 créneaux par flux à 200 ms, délai de réponse 130 ms. Chaque session persistante utilise la même socket. Ces contrôles s’ajoutent aux 88 essais, dont le registre reste inchangé.

| Mesure sur les deux nœuds | [Avant](../link/README.md) | [fresh-1](../../pilot/reconnect/README.md) |
|---|---:|---:|
| Trames sortantes écrites sous refus, livrées après et acceptées | 61/61 | 0/59 |
| Trames entrantes écrites sous refus, livrées après et acceptées | 0/61 | 0/59 |
| Réponses dans les délais après levée, entrant persistant | 32/63 | 57/58 |
| Idem, sortant persistant | 63/63 | 58/58 |
| Idem, nouvelles connexions entrantes et sortantes | 126/126 | 116/116 |
| Succès entièrement sous refus confirmé, quatre flux cibles | 0/240 | 0/228 |
| Requêtes témoins réussies sur la séquence complète | 320/320 | 320/320 |

Les bornes d’activation et de levée changent les dénominateurs. Les deux contrôles corrigés ont encore chacun un succès par flux cible après la décision signée, avant le refus stabilisé. L’activation locale est bornée à 824–837 ms et 827–841 ms, le début de cinq refus consécutifs à 936–950 ms et 944–959 ms depuis la décision. Les deltas de rejets ingress/egress sont de 2/59 et 3/61. La politique réseau du CNI est aussi active. L’effet exclusif du programme eBPF est indéterminé.

Sur le premier nœud, le récepteur lit la première demande entrante légitime après la levée avec 203,198 ms de retard sur son émission. Il l’écarte après son échéance. Le second nœud reprend dans les délais. Les observations sont compatibles avec une attente de retransmission en tête du flux. Elles ne donnent pas la cause exacte de chaque délai. On ne peut attribuer la différence de reprise au seul correctif sur ces deux contrôles.

La protection applicative dépend de la génération du bail, du contrôle d’échéance et de la coopération des deux extrémités du banc. Le filtre ne purge pas les tampons TCP. Les métadonnées des messages ne sont pas individuellement authentifiées. Ces résultats ne qualifient ni un client non coopératif ni l’agent hôte couplé au webhook.

## Vérification

Les archives privées ont été relues à l’identique sur deux comptes. Les [reçus du nœud 0](worker0.json) et [du nœud 1](worker1.json) proviennent du [rejeu](../../pilot/reconnect/replay.py) et comportent les empreintes des archives et des manifestes. Le digest de l’image est dans le champ `pin`. Pour recalculer le [CSV](summary.csv) depuis les quatre reçus publics, exécuter `python3 -I -B compare.py`. Le rejeu complet des signatures et des trames nécessite les archives privées.
