# Comparaison descriptive des renouvellements

Sur B, la première tentative C12 a échoué avant distribution du plan. Elle a laissé 127 engagements signés entre les générations 65 et 192, dont le dernier retrait. Le contrôle C13 reprend avec un nouveau Pod et le même journal. C12 reste une interruption technique sans mesure réseau. Le bras B a donc connu une exposition supplémentaire du contrôleur avant C13.

Chaque ligne représente une seule acquisition. Une même interruption peut toucher plusieurs flux à la fois. Les lettres A et B désignent des nœuds du même cluster. Voir le [protocole et les limites](../README.md).

| Nœud | Essai | Échecs cible, fenêtre native | Échecs cible, 120 s comparables | Secondes avec échec sur 120 | Échecs témoin, acquisition entière | Continuité | Verdict intégré |
|---|---|---:|---:|---:|---:|---|---|
| A | C10 | 52/1988 | 48/1920 | 10 | 0/3072 | FAIL | INCONCLUSIVE |
| A | C11 | 1022/2032 | 960/1920 | 120 | 0/3456 | FAIL | INCONCLUSIVE |
| B | C09 | 54/1968 | 54/1920 | 11 | 0/3072 | FAIL | INCONCLUSIVE |
| B | C13 | 1022/2032 | 960/1920 | 120 | 0/3456 | FAIL | INCONCLUSIVE |

La fenêtre native R2 commence avec les sondes alors que la cible est déjà autorisée. La fenêtre native R3 commence à la décision de réautorisation en cours de trafic. Toutes deux finissent avant la décision définitive de retrait. Le complément de 120 s utilise les mêmes créneaux relatifs au retrait définitif. Un échec pendant la réouverture reste dans la mesure native.

| Nœud | Paire | Écart des échecs sur 120 s, points de pourcentage | Générations pending | Lectures indisponibles | Engagements TRUSTED |
|---|---|---:|---:|---:|---:|
| A | C10 → C11 | 47,5 | 6 → 0 | 4 → 0 | 30 → 30 |
| B | C09 → C13 | 47,1875 | 6 → 0 | 4 → 0 | 30 → 30 |

## Renouvellements sous trafic avant le retrait définitif

Chaque renouvellement doit avoir une génération distincte et un engagement du journal dans la fenêtre native. Une confirmation exige une mise à jour autorisée, appliquée, signée, ni provisoire ni expirée, pour cette génération et son empreinte avant le retrait. Le grant actif au démarrage sur R2 et la réautorisation explicite sur R3 sont exclus. Les 120 s comparables constituent une autre fenêtre, sans objectif de 31.

| Essai | Génération exclue | Engagements | Confirmations / objectif | Générations pending | Lectures indisponibles | Autorisations en retard | Expirations | Engagements sur 120 s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| C09 | 33 | 31 | 31/31 | 6 | 4 | 1 | 0 | 30 |
| C10 | 264 | 31 | 31/31 | 7 | 4 | 1 | 0 | 30 |
| C11 | 332 | 31 | 31/31 | 0 | 0 | 0 | 0 | 30 |
| C13 | 228 | 31 | 31/31 | 0 | 0 | 0 | 0 | 30 |

## Disponibilité des deux modes, cible dans les deux sens

Les créneaux sur connexion déjà fermée restent des échecs de disponibilité. Aucune opération applicative n’y est émise. Ils ne prouvent aucun refus réseau. Les colonnes d’émission comptent les écritures applicatives achevées, sans compter les SYN.

| Essai | Fenêtre | Succès neufs | Succès persistants | Émissions persistantes | Créneaux déjà fermés |
|---|---|---:|---:|---:|---:|
| C09 | native | 958/984 | 956/984 | 984 | 0 |
| C09 | 120 s | 934/960 | 932/960 | 960 | 0 |
| C09 | après retrait final | 0/544 | 0/544 | 494 | 48 |
| C10 | native | 968/994 | 968/994 | 994 | 0 |
| C10 | 120 s | 936/960 | 936/960 | 960 | 0 |
| C10 | après retrait final | 0/534 | 0/534 | 494 | 38 |
| C11 | native | 1010/1016 | 0/1016 | 13 | 1003 |
| C11 | dès réouverture | 1010/1010 | 0/1010 | 7 | 1003 |
| C11 | 120 s | 960/960 | 0/960 | 0 | 960 |
| C11 | après retrait final | 0/544 | 0/544 | 0 | 544 |
| C13 | native | 1010/1016 | 0/1016 | 14 | 1002 |
| C13 | dès réouverture | 1010/1010 | 0/1010 | 8 | 1002 |
| C13 | 120 s | 960/960 | 0/960 | 0 | 960 |
| C13 | après retrait final | 0/544 | 0/544 | 0 | 544 |

Le serveur des sondes ferme la connexion après 4 s sans nouvelle trame. Le client ne rouvre jamais une connexion persistante perdue. Le code applicatif response_reset inclut une fin de flux et ne démontre aucun paquet RST. Le rapprochement des délais côté récepteur figure dans [closures.csv](closures.csv).

## Réautorisation en cours de trafic

Les colonnes d’échecs commencent à des étapes successives de la même réautorisation. Elles se recouvrent. La dernière colonne dénombre les réceptions côté cible ou client d’opérations émises pendant le refus temporaire. Une réception après l’autorisation n’est pas une réception pendant le refus.

| Essai | Décision → activation, ms | Échecs depuis décision | Depuis engagement | Depuis activation | Reçues pendant puis après le refus |
|---|---:|---:|---:|---:|---:|
| C11 | 705,139282 à 705,150509 | 1022/2032 | 1022/2032 | 1010/2020 | 0 puis 0 |
| C13 | 708,716133 à 708,723815 | 1022/2032 | 1022/2032 | 1010/2020 | 0 puis 0 |

## Retrait définitif

| Essai | Décision → activation, ms | Décision → début du refus stable commun, ms | Confirmation commune, ms | Succès initiés après activation sur la cible |
|---|---:|---:|---:|---:|
| C10 | 913,905916 à 913,921399 | 1068,435302 | 2249,452723 | 0/1068 |
| C11 | 715,454627 à 715,472233 | indét. | indét. | 0/1088 |
| C09 | 940,354012 à 940,364097 | 1043,830597 | 2224,466265 | 0/1088 |
| C13 | 696,929625 à 696,943827 | indét. | indét. | 0/1088 |

Sur A, l’écart R3 moins R2 du délai d’activation est borné entre -198,466772 et -198,433683 ms. L’écart de début du refus stable commun est indéterminé, faute de deux intervalles établis sur les quatre flux cible.

Sur B, l’écart R3 moins R2 du délai d’activation est borné entre -243,434472 et -243,410185 ms. L’écart de début du refus stable commun est indéterminé, faute de deux intervalles établis sur les quatre flux cible.

Ces bornes proviennent des deux horodatages encadrés. Les valeurs de refus stable dépendent de la cadence des sondes. Elles ne donnent pas un intervalle de confiance statistique. Les nœuds ne sont pas randomisés, l’ordre des versions reste fixe et la réautorisation sous trafic ne figure que dans R3. On ne peut isoler ni un effet causal du code, ni la contribution de chaque mécanisme, ni la probabilité d’échec sur une autre exécution.
