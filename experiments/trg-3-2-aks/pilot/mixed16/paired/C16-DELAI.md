# C16 · Pourquoi les créneaux 88 à 91 expirent

Sur les 120 s suivant la réouverture, les quatre échecs persistants sur 960 concernent tous le sens client → cible. Les connexions neuves ont réussi 960 fois sur 960. Les temps ci-dessous sont en millisecondes sur la même horloge monotone. L’origine des trois premières colonnes de temps est la borne haute signée de la réouverture. Les deux dernières partent du début de chaque tentative.

| Créneau | Début | Fin d’écriture locale | Lecture serveur | Âge au contrôle | Délai de l’écho |
|---:|---:|---:|---:|---:|---:|
| 88 | 226,285 | 228,390 | 1 235,798 | 1 009,667 | 1 009,912 |
| 89 | 474,987 | 476,924 | 1 236,068 | 761,281 | 801,851 |
| 90 | 725,094 | 726,878 | 1 236,361 | 511,415 | 551,809 |
| 91 | 974,981 | 977,363 | 1 236,584 | 261,750 | 301,971 |
| 92 | 1 225,186 | 1 228,006 | 1 236,812 | 11,772 | 51,796 |

**Le délai est consommé avant le contrôle serveur.** Les deux extrémités utilisent la même connexion depuis le créneau 0. Le serveur lit les trames 38 à 87 dans l’ordre entre +1 218,984 et +1 235,569 ms. Dès cette première lecture, l’échéance applicative du créneau 91 est déjà dépassée de 64,003 ms. Même un traitement instantané à partir de cette lecture ne sauverait aucun des quatre créneaux. Le contrôle lui-même prend 0,117 à 0,164 ms. Les reçus signés d’émission et de lecture portent la même génération 39 et la même décision, avec plus de neuf secondes de bail restantes. Les quatre refus `expired` concernent l’âge de l’opération, limité à 180 ms. Le compteur reste inchangé puis augmente d’une unité au créneau 92.

**Les 96 réceptions différées strictes sont incluses dans les 100 refus `stale_generation`.** Dans chaque sens, les 48 écritures 40 à 87 sont intégralement comprises entre le retrait et la réouverture, puis reçues après celle-ci. Les écritures 38 et 39 dans chaque sens sont terminées avant le retrait effectif. Elles expliquent les quatre refus supplémentaires pour génération obsolète. Les créneaux 88 à 91 forment un troisième cas, distinct des cent précédents.

Les journaux établissent l’ordre des lectures et les expirations. Ils ne mesurent ni l’arrivée des paquets dans le noyau ni le délai de retransmission. Les échos tardifs ne prouvent aucune exécution. Le [contraste A](A/LECTURE.md), le [rapprochement par flux](delivery-A/pair.csv) et le [lecteur applicatif](../app/review_app.py) conservent leurs dénominateurs. Le calcul détaillé sur les pièces privées vérifiées s’obtient par `python3 -I -B frames16.py --work RACINE`.
