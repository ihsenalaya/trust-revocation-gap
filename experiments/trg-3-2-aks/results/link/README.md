# Contrôleur 3.2 et programme eBPF attaché au cgroup applicatif

**L’objectif de zéro opération différée échoue.** Un contrôle par nœud, hors des 88, [nœud 0](worker0.json) et [nœud 1](worker1.json). Les deux archives par contrôle ont été relues. La génération signée passe par un relais vérifié. Le filtre est attaché par le processus de test lui-même. Cette [variante](../../pilot/scoped/README.md) ne qualifie ni l’agent hôte, ni le webhook, ni le redémarrage. Le contrôleur agit aussi sur NetworkPolicy. Les compteurs de rejet du noyau augmentent dans les deux sens, sans permettre d’attribuer chaque échec à une seule cause.

| Mesure | Nœud 0 | Nœud 1 |
|---|---:|---:|
| Activations du refus depuis le commit, s | 0,733–0,749 | 0,800–0,811 |
| Début de cinq échecs, bornes extrêmes des quatre flux cibles, s | 0,899–0,915 | 0,837–0,848 |
| Succès initiés après commit et terminés avant réouverture, par flux cible | 1 | 1 |
| Succès entièrement sous refus confirmé, quatre flux cibles | 0/124 | 0/116 |
| Rejets supplémentaires ingress / egress | 5 / 64 | 3 / 61 |
| Succès du témoin sur tout le contrôle | 160/160 | 160/160 |
| Messages différés reçus depuis la cible, dont acceptés | 31 dont 31 | 30 dont 30 |
| Messages différés reçus par la cible, dont acceptés | 31 dont 0 | 30 dont 0 |
| Après réautorisation, succès entrant sur connexion maintenue | 1/32 | 31/31 |

Chacun des six flux comporte 80 tentatives. Les deux autres flux neufs et le flux sortant maintenu retrouvent 32/32 puis 31/31 succès. Une fenêtre de requête complète exige une émission et une fin dans l’intervalle de refus. Le décompte des réceptions différées utilise l’instant d’émission et l’instant de réception serveur. Les dénominateurs diffèrent aux frontières. La séquence de cinq échecs ne prouve aucune destruction des octets en attente. L’arrivée au serveur et l’exécution applicative sont deux observations distinctes.

Les [deux](../../kernel/trg32-leaf-a-04.json) [qualifications](../../kernel/trg32-leaf-b-04.json) vérifient les hooks du cgroup courant. Les bornes sont temporelles. Deux contrôles séquentiels sur un cluster ne fondent pas une estimation populationnelle.
