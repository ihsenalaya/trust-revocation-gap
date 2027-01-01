# Adaptive Medium sur AKS — variante I

**La nouvelle file réduit l’attente de Medium de 88,7 % sur h07 et de 80,0 % sur h09.** Sur les deux traces, le délai de confirmation API est inférieur à celui de G. Les bornes de mesure restent compatibles avec un gain ou une perte face au parent immédiat H et à la référence HG. La correction traite une cause de contention. Les données ne permettent pas d’affirmer que Medium détecte toujours plus vite.

## Résultat principal

Chaque cellule porte sur quatre retraits Medium. La mesure est le délai moyen restreint à 30 s de la publication à la confirmation API observée. Les bornes résultent de l’incertitude temporelle. Elles ne constituent pas des intervalles de confiance.

| Bloc | H (s) | I (s) | I moins H (ms) | I moins G (ms) | I moins HG (ms) |
|---|---:|---:|---:|---:|---:|
| [h07](h07.csv) | 1,406–1,697 | 1,193–1,474 | −504 à +68 | −592 à −35 | −106 à +472 |
| [h09](h09.csv) | 3,843–4,134 | 3,731–4,025 | −403 à +182 | −644 à −73 | −314 à +283 |

- À 5 s, le nombre de confirmations certaines en Medium est de 4/4 pour H et I sur h07. Sur h09, H en compte 2/4 avec deux cas temporellement indéterminés. I en compte 3/4 avec un cas certainement plus tardif. Il n’est donc pas démontré qu’un événement individuel a franchi le seuil dans le bon sens.
- La fenêtre moyenne du PUT de statut est plus précoce en Medium avec I, de 130 à 162 ms sur h07 et de 105 à 136 ms sur h09. C’est une mesure secondaire. Elle ne localise pas la persistance exacte et ne remplace pas le résultat principal.
- Les 24 retraits de I sont confirmés à 10 s, dont 8/8 Medium. Aucune censure et aucun dépassement de 9 s sur les 124 intervalles High, 104 Medium et 72 Low. Les GET ayant servi à vérifier les budgets sont disponibles pour [h07](gets-h07.csv) et [h09](gets-h09.csv).

## Effets de la file et coûts

| Indicateur, H → I | h07 | h09 |
|---|---:|---:|
| Attente cumulée Medium sur 52 intervalles (ms) | 1 093,37 → 123,94 | 650,36 → 130,04 |
| Attente maximale Medium (ms) | 287,56 → 44,87 | 164,91 → 46,53 |
| Attente Medium chevauchant la préparation Low (ms) | 573,29 → 14,27 | 302,00 → 14,05 |
| Occupation cumulée de l’exécutant pour Low sur 36 intervalles (ms) | 5 981,81 → 2 583,36 | 5 674,77 → 2 556,91 |
| Attente cumulée en file Low sur ces intervalles (ms) | 92,17 → 658,54 | 149,74 → 665,40 |
| Plus grand intervalle Low (s) | 8,602 → 8,638 | 8,602 → 8,644 |
| GET source nominaux sur 72 s | 140 → 140 | 136 → 136 |
| Pics sur fenêtres glissantes de 60 et 72 s | 116 / 144 → 117 / 144 | 116 / 144 → 117 / 144 |
| Appels Kubernetes de la fenêtre | 700 → 700 | 680 → 680 |
| CPU processus (s) | 0,27 → 0,28 | 0,33 → 0,26 |
| RSS en fin de fenêtre (octets) | 39 583 744 → 39 059 456 | 38 928 384 → 39 321 600 |

**Contrepartie observée.** Les départs Low sont retardés en file. La borne du PUT moyen Low est plus tardive de 75 à 109 ms sur h07 et de 123 à 157 ms sur h09. En High, le PUT moyen est plus tôt sur h07 et plus tard sur h09. Pour ces deux classes, les différences de délai API I moins H recouvrent zéro sur chacun des deux blocs. Les confirmations certaines à 5 s restent à 4/4 en High et 2/4 en Low par bloc, avec un cas Low indéterminé sur h07 dans les deux versions. La marge de Low sous τ reste inférieure à 400 ms. Le pic de 144 GET sur 72 s atteint le plafond. L’augmentation d’une lecture du pic à 60 s reste dans le budget de 120.

## Ce qui a changé

Le [correctif](overlay.py) réutilise la date déjà calculée par le limiteur de la source. À 120 GET/min, avec un seul exécutant, la file attend pour relancer une cible Low jusqu’à 50 ms avant la permission de lecture si cette date est postérieure à son échéance. Ces 50 ms représentent un intervalle au débit Kubernetes de 20 requêtes/s. Le contrôle final du GET reste en place. Medium et High peuvent donc utiliser le temps qui aurait été passé à attendre dans une réconciliation Low. Aucun appel n’est déclenché à partir du calendrier des retraits.

Le premier tour, les reprises d’erreur et les périodes restent inchangés. Le temps en file de Low inclut le report volontaire et se mesure depuis l’échéance initiale. Il faut donc l’examiner conjointement avec les délais de détection, les écarts entre consultations et le temps de traitement. Les décomptes de la [file](queue.csv) couvrent les tours suivant le premier. Un chevauchement est une intersection d’intervalles sur le même contrôleur, sans identification de chaque cause d’attente.

## Vérification et limites

Deux essais AKS supplémentaires, un seul par stimulus sur le même nœud de collecte. Les contrôles précédents sont réutilisés, sans nouvelle exécution. Le cluster et les namespaces sont les mêmes que pour H. Les deux nœuds ont changé entre les sessions, avec la même version du noyau et de containerd. La charge externe, la position des lectures par rapport au retrait et la latence de l’API peuvent varier. Quatre événements d’un même bloc ne sont pas quatre réplications indépendantes. Les écarts ne démontrent ni une amélioration générale, ni une équivalence, ni une garantie contre la famine en surcharge.

Les trois suites Go ciblées et le [test de réservation](reservation_test.go) ont réussi avant la construction ACR. L’image ajoute le binaire I au parent H. Le reçu `receipt.json` n’a pas été produit : la session d’exécution s’est arrêtée avant. Le commit de départ, le binaire et le digest exécuté restent épinglés dans [replay.py](replay.py) et le [plan](PLAN.md). Avant la publication, le 1er janvier 2027, les tests et les rejeux publics ont été relancés avec succès, les deux copies privées comparées à l’identique et le cluster AKS constaté arrêté. Les deux copies privées de chaque acquisition ont été vérifiées octet par octet. Les [projections publiques](proof/) sont expurgées. Le rejeu complet des signatures et des identités nécessite les archives privées.

[Plan figé](PLAN.md) · [Commandes de rejeu](REJEU.md) · [Empreintes](SHA256SUMS) · [Référence H](../medium39/README.md)
