# Contrôle de connectivité P2 sur AKS

**Effet sélectif réversible observé.** [Reçu du rejeu](receipt.json). Les 8 essais de référence gardent leur verdict. Cette acquisition complémentaire intra-nœud crée directement une NetworkPolicy sans activer le contrôleur TRG. Elle teste l’intervention réseau seule. Les connexions HTTP sont neuves. Les opérations du serveur et les réponses client sont rapprochées.

| Flux | Avant, cinq succès | Sur 60 s | Récupération |
|---|---:|---:|---:|
| Client vers cible | 5/5 | 239 expirations sur 239 | 60/60 |
| Client vers témoin | 5/5 | 240 succès sur 240 | 60/60 |
| Cible en boucle locale | 5/5 | 240 succès sur 240 | 60/60 |
| Témoin en boucle locale | 5/5 | 240 succès sur 240 | 60/60 |

Aucune des 239 requêtes retenues n’apparaît à la cible. Les dénominateurs sont ceux de la fenêtre complète de requête. Le premier échec est observé entre 0,291 et 0,803 s après création, la confirmation des cinq échecs entre 1,291 et 1,803 s. Après suppression par UID et version, la confirmation de cinq succès intervient entre 1,145 et 1,888 s. Ce sont des bornes d’observation. Le contrôleur TRG, sa décision et la latence de programmation du noyau ne sont pas mesurés.

Un seul Pod sélectionné, suivi de la création et de la suppression, témoins continus et récupération étayent l’effet de cette intervention. Aucune télémétrie paquet → UID de règle n’a été recueillie. Conserver INCONCLUSIVE pour cette attribution. Ne pas extrapoler aux connexions persistantes ou aux huit essais historiques.

La [première tentative](../../p2/REPRISE.md) est un incident avant politique. Les deux copies de chaque archive ont été relues. La reprise instrumentale préserve la cadence, l’UID et le contrat HTTP. Les scripts de relecture et les SHA sont fournis, les traces réseau identifiantes restent privées.
