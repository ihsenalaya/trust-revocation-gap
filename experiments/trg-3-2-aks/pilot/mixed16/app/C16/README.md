# C16 sur le nœud A

**96/96 opérations différées refusées et aucune exécutée. La continuité de la reprise échoue.** L'application vérifie le reçu signé de l'agent, la génération, le bail et l'âge de l'opération. Son seul effet métier est un incrément local. L'écho TCP peut transporter un refus.

| Population | Créneaux | Reçus par le serveur | Acceptés | Incréments |
|---|---:|---:|---:|---:|
| Cible sur 216 s, périodes bloquées comprises | 3 456 | 2 256 | 2 152 | 2 152 |
| Écrits entièrement sous blocage et livrés après la réouverture | 96 | 96 | 0 | 0 |
| Ancienne génération, y compris les quatre émissions antérieures au blocage | 100 | 100 | 0 | 0 |
| 120 s après l'activation du rétablissement | 1 920 | 1 920 | 1 916 | 1 916 |
| Dont admissibles au contrôle serveur avant 180 ms | 1 916 | 1 916 | 1 916 | 1 916 |

Les lignes se recouvrent. Les 100 opérations d'ancienne génération avaient également dépassé 180 ms. Le motif journalisé est la génération obsolète, contrôlée avant l'âge du message. Ce lot ne suffit pas à isoler le bénéfice de la génération pour une opération encore fraîche. Quatre autres opérations de génération légitime et de bail valide ont expiré dans le flux persistant du client vers la cible. Aucun de ces quatre retards ne peut être rattrapé par une validation serveur plus rapide. Ils figurent dans le dénominateur de disponibilité.

Sur la fenêtre commune, C14 comptait 960/960 réponses à temps sur flux persistants, C16 en compte 956/960. Les connexions neuves restent à 960/960. Les témoins ont répondu dans les 3 456 créneaux de C16. Le contrôle historique ne comportait aucun compteur d'exécution. Ses 104 messages différés sont des réceptions TCP, sans verdict applicatif rétrospectif.

## Coût et portée

Le contrôle à réception prend en médiane 0,271 ms écoulée et 0,243 ms CPU sur 2 256 opérations, avec un p95 de 0,738 ms et 0,328 ms respectivement. Le temps CPU cumulé des processus client et cible passe de 3,848 à 5,570 s sur 216 s, soit +1,723 s (+44,8 %). Le témoin passe de 1,518 à 1,527 s. Ce contraste descriptif comprend les signatures vérifiées, les lectures et la journalisation. Il ne chiffre pas le coût global du cluster.

Les 31 renouvellements sont documentés. Après l'activation du retrait final, aucune réception sur les 1 088 créneaux cible, dont 317 avec écriture. Des fermetures de socket et une référence insuffisante empêchent d'attribuer toutes les pertes au filtrage. Le verdict intégré reste INCONCLUSIVE. Les deux modes persistants montrent pourquoi l'isolement réseau seul ne suffit pas à purger le tampon TCP.

## Vérification

- [Comparaison C14 et C16](../../paired/A/LECTURE.md) et [jointures](../../paired/delivery-A/joins.csv).
- [Données par opération](operations.csv), [effectifs et coûts](result.json) et [contrat](../PROTOCOL.md).
- Depuis la racine de l'expérience, exécuter `python -I -B pilot/mixed16/app/review_app.py 16` avec cryptography. Le lecteur public recalcule les effectifs et les statistiques individuelles. Les temps CPU de processus et la vérification des signatures sur les deux archives exigent les preuves privées.
