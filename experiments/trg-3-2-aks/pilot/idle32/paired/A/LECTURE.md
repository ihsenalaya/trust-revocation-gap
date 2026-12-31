# Nœud A · C11 et C14

Chaque essai programme 864 créneaux par flux, dans deux sens et deux modes TCP, pour la cible et le témoin. Les échecs ci-dessous sont ceux des 120 s suivant la borne haute signée du rétablissement. Les opérations aux limites de cette fenêtre restent séparées.

| Flux | Référence | idle01 | Écart des taux (points) | Sensibilité aux frontières (points) |
|---|---:|---:|---:|---:|
| Cible, nouvelles | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |
| Cible, persistantes | 960/960 | 0/960 | -100,000 | -100,000 à -100,000 |
| Témoin, nouvelles | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |
| Témoin, persistantes | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |

## Retrait temporaire et réouverture

| Essai | T2 du retrait (ms) | T2 du rétablissement (ms) | Refus stable sur les flux cible | Requêtes écrites sous refus | Reçues sous refus | Reçues après rétablissement | Réception à la frontière |
|---|---:|---:|---:|---:|---:|---:|---:|
| C11 | 710,800–710,812 | 705,139–705,151 | 4/4 | 88 | 0 | 0 | 0 |
| C14 | 711,788–711,802 | 720,456–720,469 | 2/4 | 104 | 0 | 104 | 0 |

Chaque délai T2 part de la décision correspondante. Le décompte des refus stables exclut une perte apparente suivie d’une réception différée. Les écritures sont comptées sur les deux sens et les deux modes. Une écriture locale peut rester dans le tampon TCP.

## Retrait définitif

| Essai | Renouvellements confirmés / objectif | T2 final (ms) | T3 (ms) | T4 commun, début puis confirmation (ms) | Continuité | Verdict intégré |
|---|---:|---:|---:|---:|---|---|
| C11 | 31/31 | 715,455–715,472 | 1114,192 | indét. | FAIL | INCONCLUSIVE |
| C14 | 31/31 | 690,745–690,760 | 1091,315 | 911,597–2093,530 | FAIL | INCONCLUSIVE |

Les intervalles et délais de ce tableau partent de la décision finale. T2 encadre la mise à jour signée, T3 est la première perte compatible et T4 exige un refus stable des quatre flux de la cible. Un créneau fermé sans écriture ne prouve aucun blocage réseau.

## Connexions persistantes de la cible

| Essai | Direction | Fermés sans émission sur 120 s | Première réussite après reprise (ms) | Dernier envoi réussi avant ou après T0 final (ms) | Dernière réponse (ms) | Réceptions différées | Échos reçus après échec client |
|---|---|---:|---:|---:|---:|---:|---:|
| C11 | client → cible | 474 | aucune observée | -137815,847 | -137814,518 | 0 | 0 |
| C11 | cible → client | 479 | aucune observée | -137815,990 | -137814,572 | 0 | 0 |
| C14 | client → cible | 0 | 214,075 | 161,871 | 162,997 | 52 | 53 |
| C14 | cible → client | 0 | 214,428 | 161,088 | 163,344 | 52 | 53 |

La première réussite est comptée pour une opération démarrée après la borne haute du rétablissement, avec la marge temporelle de 5 ms. Le dernier envoi réussi correspond à un résultat client à temps. Une réponse tardive peut survenir après la dernière réussite. Les réceptions différées concernent les écritures effectuées pendant le refus et reçues après la réouverture. Les échos après échec client couvrent les 216 s. Une réception TCP ne démontre aucune exécution métier.

Chaque branche compte une seule acquisition. La sonde, les identités de signature et le journal ont changé ensemble. Les anciennes branches réutilisaient leurs journaux. Les nouvelles démarrent sur des autorisations indépendantes. Cette comparaison descriptive ne sépare pas les effets de ces changements et ne permet pas de calculer un intervalle de confiance entre acquisitions.
