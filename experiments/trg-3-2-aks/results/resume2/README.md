# Lecture continue et reprise TCP sur AKS

**Résultat défavorable.** Les deux essais du 31 décembre 2026 conservent les 80 créneaux par flux à 200 ms et la limite de 130 ms. La [variante fresh-2](../../pilot/resume2/README.md) lit les réponses en continu et ajoute des observations TCP_INFO et SO_COOKIE. Les deux traces de chaque nœud sont sur les mêmes connexions pendant la séquence. Le registre des 88 reste inchangé.

| Critère | [fresh-1](../fresh/README.md) | fresh-2 |
|---|---:|---:|
| Reprise entrante sur la connexion initiale | 57/58 | 0/57 |
| Reprise sortante sur la connexion initiale | 58/58 | 57/57 |
| Nouvelles connexions dans les deux sens après levée | 116/116 | 114/114 |
| Succès pendant le refus confirmé | 0/228 | 0/244 |
| Témoins | 320/320 | 320/320 |

Le premier échec de fresh-1 est antérieur à la validation du message. La séquence 49 parvient au récepteur 309,487 ms après la levée pour une échéance à 235,218 ms. Le traitement de sa décision prend 3,646 µs. La lecture continue des réponses ne résout pas la cause du retard.

En entrée, au terme du premier créneau après réautorisation, le noyau rapporte sur les deux nœuds une retransmission en cours, 3 040 octets non envoyés et un temporisateur de 6,432 s, contre 3,216 s au dernier relevé précédant la levée. L’identifiant de socket reste constant. L’attente d’un segment antérieur est l’explication la mieux étayée. Le contrôle ne retrace pas tous les segments sur le réseau et ne permet pas d’attribuer la régression au seul changement de lecteur.

Les 63 écritures entrantes entièrement sous refus restent sans réception correspondante dans la capture. Il n’y a donc aucune décision du serveur sur ces 63 messages. Les 63 écritures sortantes entièrement sous refus sont reçues ultérieurement et aucune n’est acceptée. Une trame déjà expirée ne démontre pas à elle seule l’effet propre de la génération. Une nouvelle connexion peut rétablir le service, sans rétablir la socket existante. Cette variante ne doit pas être retenue comme correctif de reprise.

Les [reçus du nœud 0](worker0.json) et [du nœud 1](worker1.json) sont les sorties du [lecteur](../../pilot/resume2/replay.py) après relecture de deux copies de chaque archive. Le champ `pin` fixe le manifeste de l’image, et `socket` distingue écriture complète, observation du destinataire et décision applicative. Recalculer le [tableau des flux](summary.csv) par `python3 -I -B compare.py`. Le rejeu complet nécessite les traces privées.
