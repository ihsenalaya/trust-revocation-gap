# Nœud A · C19 comparé à C16

**Les 1 920 échéances de la fenêtre de 120 s suivant l’activation ont été respectées. La continuité depuis la décision reste en échec.** Dans les 691,880 à 691,888 ms nécessaires à l’application de la réautorisation, 12 des 2 048 créneaux ouverts depuis la décision ont échoué. Six connexions neuves ont échoué et six opérations persistantes ont été livrées en retard, puis refusées. Les quatre flux ont ensuite livré 2 036 réponses à temps sur 2 036 jusqu’au retrait suivant, dont la fenêtre de 120 s. Ces dénominateurs se recouvrent. Le verdict intégré reste `INCONCLUSIVE`.

## Reprise et coût

| Mesure | C16 | C19 |
|---|---:|---:|
| Opérations à temps exécutées sur 120 s | 1 916/1 920 | 1 920/1 920 |
| Rejets d’opérations émises sous retrait puis livrées après réautorisation | 96/96 | 88/88 |
| Exécutions de ces opérations | 0/96 | 0/88 |
| CPU client et cible sur 216 s, en secondes CPU | 5,570 | 6,163 |

Le surcoût observé atteint 10,64 % pour les deux sondes réunies. Pour 1 916 créneaux appariables avec réponse et exécution réussies dans les deux essais, la médiane des écarts du délai entre émission et fin du contrôle serveur atteint +0,309 ms et le 95e centile +1,955 ms. Ces créneaux partagent les mêmes deux essais. Ils ne constituent pas des répétitions indépendantes. Le coût inclut le diagnostic et le contrôle de génération.

La file d’émission de la connexion initiale contenait 15 822 octets au premier envoi de reprise dans chaque sens, avec un segment non acquitté, un indicateur de recul de 5 et des temporisateurs de 6,432 s et 6,496 s. Il restait des octets jusqu’au relevé à environ +1,985 s. Le relevé à +2,235 s montre une file vide et une retransmission supplémentaire. La durée du temporisateur ne mesure pas directement l’attente subie. Cette observation est compatible avec le blocage en tête de file des anciennes opérations sur un flux TCP ordonné. Les traces anciennes ne permettent pas de reconstruire chaque retransmission.

Le client a utilisé 9 fois la connexion de réserve et la cible 8 fois avant de reprendre la première connexion aux séquences 93 et 92. Les deux connexions par sens étaient préétablies. Il s’agit d’une variante à deux connexions, sans nouvelle tentative applicative. Chaque sens persistant a réussi 480/480 créneaux de reprise, tout comme chaque sens en connexions neuves.

## Fraîcheur et génération

Les 88 messages différés étaient tous trop anciens. Le contraste inséré lors de la rotation signée 34 → 35 permet de séparer les causes. Les deux opérations de chaque direction ont partagé une trame du créneau 16. Les anciens baux avaient encore plus de 6,44 s de validité sur les deux horloges. L’âge commun était de 4,722 ms du client vers la cible et de 4,512 ms dans l’autre sens. Aucune duplication. Les deux anciennes opérations ont été refusées pour `stale_generation` avec zéro incrément. Les deux opérations courantes ont été acceptées avec un incrément chacune. Cet essai vérifie l’application à la rotation d’une autorisation encore valide. Il ne démontre pas une telle arrivée spontanée après le retrait réseau.

Sur les 3 456 créneaux ciblés, 2 607 émissions, 2 284 réceptions, 92 refus applicatifs et 2 192 exécutions. Les 88 différés n’en constituent qu’un sous-ensemble. Les deux défis anciens supplémentaires ne sont pas des créneaux. Le témoin a réussi 3 456/3 456 échanges. Les 32 renouvellements observés sur 32 sont confirmés, sans Pending, expiration de bail ni indisponibilité relevée. Après l’activation du retrait final, aucune réception sur 1 072 créneaux dont 319 émissions. L’activation arrive entre 676,553 et 676,563 ms après la décision, le début commun des refus à 901,776 ms et leur confirmation à 2 083,098 ms. Le réseau et les contrôles applicatifs sont évalués séparément.

## Rejeu et portée

Les deux sauvegardes privées ont été relues avant la projection. Le contrôle privé vérifie les reçus signés, les identités et les horodatages. Les signatures concernent les reçus de l’agent. Le compteur d’exécution appartient à l’application de test. L’export public permet de recalculer les comptes et les écarts. Il ne contient pas les clés ni les journaux privés permettant de répéter l’authentification.

À partir de `experiments/trg-3-2-aks` avec Python 3, exécuter les commandes suivantes.

```sh
cd pilot/recover19/audit
python3 -I -B review19.py 19
python3 -I -B windows.py 19
python3 -I -B compare.py 19
```

[Opérations](operations.csv) · [Fenêtres imbriquées](windows.csv) · [Contraste avec les références](comparison.csv) · [Renouvellements](renewals.csv) · [Temps et empreintes des preuves](timing.json) · [Verdicts applicatifs](result.json) · [Plan et définition des deux voies](../../PROTOCOL.md)
