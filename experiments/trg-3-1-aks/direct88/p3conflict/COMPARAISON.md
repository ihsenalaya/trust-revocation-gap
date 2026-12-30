# Évictions sous charge, deux contrôles AKS à 80 cibles et 2 workers

**Le dernier relevé montre 80 canaux appliqués sur 80 avec dd2k, contre 76 avec dd2f. La convergence de la vague a pris 3,50 s de plus.** À 60 s, les deux vagues satisfont le critère de confirmation API pour toutes les cibles et le suivi de stabilité d’au moins 3 s. Ces deux contrôles complémentaires n’ajoutent aucune position aux 88 essais.

Les deux versions utilisent le stimulus `p3-01-80-2`, les mêmes 80 digests, la même préparation des baux et la même limite Kubernetes de 40 requêtes par seconde avec une rafale de 60. Chaque colonne représente une seule vague. Les [résultats complets et leurs empreintes](comparison.csv) séparent les deux exécutions.

| Indicateur | [P3Fix dd2f](../p3fix/p3-01-80-2.json) | [P3Conflict dd2k](p3-01-80-2.json) |
|---|---:|---:|
| Baux valides à la barrière | 80/80 | 80/80 |
| Confirmations à 5 / 10 / 30 / 60 s | 6 / 14 / 48 / 80 | 6 / 14 / 45 / 80 |
| Première confirmation de vague | 2,292 s | 2,292 s |
| Convergence de la vague | 49,030 s | 52,526 s |
| Dernier état `REVOKED/applied` | 76/80 | 80/80 |
| Réponses initiales 201 / 404 / 409 à l’éviction | 10 / 58 / 12 | 5 / 65 / 10 |
| Dernier état `REVOKED/applied` parmi les 409 | 8/12 | 10/10 |
| Dernier état `REVOKED/failed` parmi les 409 | 4/12 | 0/10 |
| Retard médian / maximal au lancement des réconciliations | 43,140 / 53,348 s | 45,390 / 56,644 s |
| CPU de l’opérateur pendant la mesure | 2,04 s | 2,19 s |
| Maximum RSS échantillonné de l’opérateur | 54 345 728 octets | 57 016 320 octets |

## Ce qu’apportent les relectures

Sous dd2f, [le croisement des réponses et des canaux](../p3fix/channels.json) relie les quatre canaux en échec à des 409. Les huit autres conflits aboutissent à un dernier relevé appliqué. Un code de réponse seul ne permet donc pas de déduire le dernier état.

Sous dd2k, les 65 réponses 404 et 10 réponses 409 aux demandes d’éviction sont suivies de **75 GET directs du Pod nommé**, tous revenus avec un 404 vérifié. Les dix conflits satisfont aussi le contrôle de révocation, d’identité, de réduction à zéro et de filiation Deployment–ReplicaSet–Pods. Les relectures associées n’ont détecté aucun remplacement. Aucune éviction n’a nécessité une seconde demande. Le compteur de trois reprises planifiées concerne les réconciliations de l’opérateur. Il ne prouve ni trois reprises d’éviction ni un lien avec les conflits. Le chemin de nouvelle demande sur un Pod encore présent reste à éprouver en conditions réelles.

## Portée de la comparaison

La confirmation combine le statut révoqué de l’ATA, la demande marquée de zéro réplique et l’absence stable des Pods dans l’API pendant au moins une seconde. L’état opérationnel du canal est lu séparément. Ces preuves ne datent ni l’arrêt du dernier processus Linux ni une coupure réseau. Les horizons partent de la signature de chaque cible. Les délais de vague partent de la première signature. Les deux séries ne montrent aucun intervalle entre fins de listes de Pods dépassant 750 ms.

Le gain observé de 5 points sur les canaux coïncide avec trois confirmations de moins à 30 s, une consommation supplémentaire de 0,15 s CPU et un maximum RSS supérieur de 2 670 592 octets. Les 356 et 353 appels API publiés couvrent seulement la préparation. Ils ne mesurent pas la charge totale des relectures d’éviction. Le retard en file peut inclure la pause de préparation et ne s’ajoute pas au délai de convergence.

Les cibles partagent opérateur, file et infrastructure. La composition des réponses initiales diffère entre vagues. Avec une seule vague par version, cette comparaison descriptive ne permet pas d’isoler l’effet du correctif, d’établir une accélération ou d’extrapoler un taux d’échec.

## Vérification

Depuis ce dossier, exécuter `python3 -I -B compare.py`. Le script contrôle les empreintes des trois sources publiques, la filiation au relevé de canaux dd2f, les dénominateurs et l’égalité du CSV régénéré en mémoire. Pour créer le fichier dans une copie sans CSV, utiliser `python3 -I -B compare.py --write`. La création refuse tout écrasement. Les cellules `NA` indiquent une donnée absente de la projection dd2f ou une différence non applicable. Un zéro calculé sur une répartition exhaustive ou explicitement consigné reste distinct de `NA`. La vérification publique complète le [rejeu des archives privées](README.md).
