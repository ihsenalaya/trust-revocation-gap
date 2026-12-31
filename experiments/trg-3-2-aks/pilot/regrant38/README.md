# TRG 3.2 — réautorisation TCP intégrée sur AKS

**Résultat du 31 décembre 2026.** Les six essais ont rétabli le trafic. Aucun ne satisfait les deux objectifs de réautorisation sous 200 ms et de continuité TCP sans dépassement. La connexion persistante entrante reste la plus lente. Ces observations complètent les expériences précédentes, sans modifier leurs dénominateurs.

[Mesures](results.csv) · [Détail par flux](flows.csv) · [Livraisons différées](delayed.csv) · [Tentatives](attempts.csv) · [Traces expurgées](proof/) · [Rejeu](REJEU.md)

## Décision de réautorisation et reprise observée

Un essai par variante et par nœud. Les temps sont en millisecondes depuis la décision du contrôleur, sur le même démarrage Linux pour toute une ligne. La colonne « carte » donne la borne haute de l'écriture eBPF confirmée par relecture. « Quatre flux » est le maximum des premières réponses à temps pour chacune des quatre liaisons ciblées, sur des requêtes commencées après la décision, hors marge de 5 ms. Cette colonne ne mesure pas un instant interne de programmation. Les taux incluent toutes les requêtes strictement postérieures aux deux bornes indiquées, sans marge. Les deux fenêtres se chevauchent.

| Nœud | Variante | Carte | Quatre flux | À temps depuis décision | À temps après carte | Échos différés après carte |
|---|---|---:|---:|---:|---:|---:|
| A | Série | 282,710 | 1 270,321 | 65/72 | 65/68 | 20 |
| A | Parallèle | 212,582 | 1 329,511 | 68/72 | 68/72 | 18 |
| A | Parallèle + option TCP | 224,388 | 998,743 | 69/72 | 69/72 | 18 |
| B | Série | 226,806 | 1 268,769 | 65/72 | 65/68 | 20 |
| B | Parallèle | 273,142 | 1 336,218 | 65/76 | 65/68 | 20 |
| B | Parallèle + option TCP | 238,017 | 892,355 | 70/76 | 70/72 | 18 |

Les échos différés sont comptés lorsque l'écriture TCP est entièrement réalisée pendant le refus et que la lecture distante suit la réouverture. Ce décompte inclut les écritures entre décision et carte. Il ne prouve ni le rejet ni l'exécution d'une opération applicative. La [table détaillée](delayed.csv) sépare les émissions antérieures à la décision de réautorisation et l'âge à la réception.

## Ce qui a changé

- **Série 381.** Dans [C21](../reauth21/audit/LAG21.md), la première lecture a maintenu le refus temporaire et l'autorisation est arrivée au cycle suivant, entre 686,954 et 686,960 ms. Ici, une nouvelle décision signée succédant au retrait réveille le lecteur. Le signal n'accorde aucun droit. L'agent relit les identités et la décision sur l'API puis attend une publication cohérente, au plus huit lectures complètes bornées, sans prolonger le bail. Le contrôleur retire la règle possédée avec ses préconditions UID et version, et observe son absence. Le cycle maintient le refus jusqu'au statut appliqué. La comparaison à C21 est descriptive. Ce pilote court ne reproduit pas sa charge longue ni son permis applicatif.
- **Série 382.** Les GET indépendants du contrôleur et les deux groupes de lectures de l'agent sont parallélisés. Les contrôles d'identité, les deux lectures de chaque objet, le journal signé et les barrières entre groupes sont conservés. Le délai de carte diminue de 70,128 ms sur A et augmente de 46,335 ms sur B. Les 28 et 41 GET tracés sur la voie de décision, reprises comprises, ne représentent pas la totalité des appels Kubernetes. Les deux modifications sont conjointes.
- **Série 383.** Même exécutable de contrôle, même agent et même objet eBPF que 382. Seuls les émetteurs persistants activent et relisent l'option Linux [TCP_THIN_LINEAR_TIMEOUTS](https://docs.kernel.org/networking/tcp-thin.html). Le noyau décide de son application. Aucun changement de paramètre système. La première réponse ponctuelle du flux le plus lent arrive 330,768 ms plus tôt sur A et 443,863 ms plus tôt sur B que pour 382. Le délai de carte ne suit pas systématiquement cette évolution. La cadence auxiliaire donne aussi une reprise tardive, à 674,510 et 639,473 ms depuis la décision. Ces écarts isolés ne démontrent pas un gain généralisable.

## Ce qui reste en défaut

Sur 383, les cinq dépassements après activation sont tous sur la connexion déjà établie du client vers la cible. Les connexions neuves et le sens cible vers témoin respectent le délai après carte. Les horodatages placent les retards entre la fin de l'envoi local et la lecture serveur. Les arrivées groupées sont compatibles avec une retransmission et la livraison ordonnée de TCP. L'option relue ne prouve pas quelle temporisation le noyau a effectivement utilisée. Les mesures n'incluent ni capture des ACK ni chronologie des retransmissions.

Sur chaque ligne, 36/36 opérations principales dont le délai complet tombe dans la fenêtre de refus ont expiré et aucune lecture ou réponse de la cible n'a été vue dans cette fenêtre, y compris sans marge. Les 160/160 requêtes témoins à 250 ms et les 500/500 auxiliaires à 20 ms ont réussi par essai. Les émissions différées attestent qu'un refus réseau temporaire ne purge pas les files TCP. Le contrôle de génération au point d'exécution reste nécessaire. La NetworkPolicy et eBPF sont actifs conjointement. L'effet isolé de l'un des deux mécanismes n'est pas identifiable ici.

## Portée et limites

Chaque essai intègre le collecteur de preuve contrôlée, la décision TRG, le journal et les rapports signés, le canal appliqué, le retrait de politique, les programmes ingress et egress du cgroup, leur relecture et des sondes indépendantes. Les deux nœuds sont testés successivement. Tous les Pods d'un essai sont sur le même nœud. Les charges, l'admission et les redémarrages de la campagne longue ne sont pas requalifiés. Aucun résultat de performance CPU n'est déduit.

L'observateur indépendant voit le cgroup actif sans attachement direct, puis avec les deux programmes, puis vide lors de trois observations successives après fermeture. La lecture de chaque lien par identifiant depuis l'agent renvoie « operation not permitted ». Le détachement direct sur ce cgroup est observé, la destruction globale de tous les objets noyau n'est pas certifiée. Les liens de cette variante sont temporaires.

Les essais sont exploratoires. L'ordre des variantes est fixe. Les requêtes d'un essai ne sont pas des répétitions indépendantes. Les contrôles mesurent un retour de service dans un laboratoire défensif, sans garantie de production.
