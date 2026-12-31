# Nœud B · C20 comparé à C17 et C18

**Les 1 920 échéances de reprise après activation ont été respectées. Dès la décision, la continuité stricte reste en échec.** L’activation de la réautorisation est survenue entre 649,635 et 649,645 ms après la décision. Jusqu’au retrait suivant, 1 990 réponses sont arrivées à temps sur 2 000 depuis la décision. Parmi ces réponses, deux témoignent d’un refus applicatif. Après activation, 1 988/1 988 échanges ont réussi. Ces comptes incluent les 120 s comparables. Le verdict intégré reste `INCONCLUSIVE`.

## Reprise et coût

| Mesure | C17 | C18 | C20 |
|---|---:|---:|---:|
| Exécutions dans les délais sur 120 s | 1 916/1 920 | 1 909/1 920 | 1 920/1 920 |
| Rejets des messages émis sous retrait puis livrés après réautorisation | 96/96 | 80/80 | 104/104 |
| Exécutions de ces messages | 0/96 | 0/80 | 0/104 |
| CPU client et cible sur 216 s, en secondes CPU | 4,925 | 4,903 | 5,468 |

Le CPU des deux sondes augmente de 11,03 % par rapport à C17 et de 11,53 % par rapport à C18. Sur les créneaux réussis communs, le délai entre émission et fin du contrôle serveur augmente en médiane de 0,349 ms face à C17 et de 0,350 ms face à C18. Les 95es centiles des écarts atteignent 1,843 ms et 1,901 ms. L’instrumentation est comprise dans ces contrastes descriptifs. Une exécution par configuration ne permet pas d’attribuer chaque variation au correctif.

Dans chaque sens, la file de la connexion persistante contenait 18 230 octets avant le créneau 91, environ 18 ms avant l’activation. Les temporisateurs indiquaient 6,432 s et 6,496 s, mais les files étaient déjà vides au relevé suivant. La réserve a servi le créneau 92, puis la voie initiale a repris au 93. Les quatre flux restent tous à 480/480 sur les 120 s. Le vidage rapide sur B limite l’attribution du gain à la seconde connexion seule.

## Livraison, autorisation et exécution

Sur les 3 456 créneaux de la cible, 2 575 émissions, 2 252 réceptions et 2 146 réponses réseau à temps. L’application a refusé 108 opérations ordinaires et en a exécuté 2 144. Deux messages du créneau 91, émis pendant le retrait et livrés après la réautorisation, avaient seulement 58,013 ms et 57,750 ms. Ils ont reçu une réponse de refus dans les délais, sans incrément. Leurs générations 36 étaient antérieures à la génération active 38. Ils étaient aussi sans autorisation à l’émission. Leur rejet ne suffit donc pas à isoler l’effet propre de la génération.

Le contraste distinct du créneau 8 confronte les générations 34 et 35 encore valides. Les âges de 3,158 ms et 3,567 ms sont inférieurs à 180 ms, et la marge restante de l’ancien bail dépasse 6,73 s aux deux horloges. Dans les deux sens, aucune duplication, refus pour `stale_generation` exclusivement et aucun incrément ancien. Chaque opération courante a ajouté une unité. Ces deux défis anciens ne sont pas ajoutés aux 3 456 créneaux. Le contrôle porte sur une rotation entre deux autorisations avant le retrait réseau.

Les 31 renouvellements sur 31 sont confirmés, sans Pending, expiration de bail ou indisponibilité relevée. Le témoin réussit 3 456/3 456 échanges. L’activation du retrait final intervient entre 726,648 et 726,661 ms, le début commun des refus à 932,383 ms et la confirmation à 2 113,806 ms après décision. Aucune réception pour les 1 088 créneaux après activation finale, dont 319 émissions. Ces événements ne démontrent pas un arrêt de processus.

## Rejeu et portée

Les deux sauvegardes privées ont été relues avant la projection. Le contrôle privé vérifie les reçus signés, les identités et les horodatages. Les signatures concernent les reçus de l’agent. Le compteur d’exécution appartient à l’application de test. L’export public permet de recalculer les comptes et les écarts. Il ne contient pas les clés ni les journaux privés permettant de répéter l’authentification.

À partir de `experiments/trg-3-2-aks` avec Python 3, exécuter les commandes suivantes.

```sh
cd pilot/recover19/audit
python3 -I -B review19.py 20
python3 -I -B windows.py 20
python3 -I -B compare.py 20
```

[Opérations](operations.csv) · [Fenêtres imbriquées](windows.csv) · [Contraste avec les références](comparison.csv) · [Renouvellements](renewals.csv) · [Temps et empreintes des preuves](timing.json) · [Verdicts applicatifs](result.json) · [Plan et définition des deux voies](../../PROTOCOL.md)
