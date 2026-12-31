# Nœud B · C13 et C15

Chaque essai programme 864 créneaux par flux, dans deux sens et deux modes TCP, pour la cible et le témoin. Les échecs ci-dessous sont ceux des 120 s suivant la borne haute signée du rétablissement. Les opérations aux limites de cette fenêtre restent séparées.

| Flux | Référence | idle01 | Écart des taux (points) | Sensibilité aux frontières (points) |
|---|---:|---:|---:|---:|
| Cible, nouvelles | 0/960 | 4/960 | +0,417 | +0,417 à +0,417 |
| Cible, persistantes | 960/960 | 6/960 | -99,375 | -99,375 à -99,375 |
| Témoin, nouvelles | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |
| Témoin, persistantes | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |

## Retrait temporaire et réouverture

| Essai | T2 du retrait (ms) | T2 du rétablissement (ms) | Refus stable sur les flux cible | Requêtes écrites sous refus | Reçues sous refus | Reçues après rétablissement | Réception à la frontière |
|---|---:|---:|---:|---:|---:|---:|---:|
| C13 | 719,922–719,936 | 708,716–708,724 | 4/4 | 88 | 0 | 0 | 0 |
| C15 | 709,483–709,498 | 754,927–754,933 | 2/4 | 96 | 0 | 96 | 0 |

Chaque délai T2 part de la décision correspondante. Le décompte des refus stables exclut une perte apparente suivie d’une réception différée. Les écritures sont comptées sur les deux sens et les deux modes. Une écriture locale peut rester dans le tampon TCP.

## Retrait définitif

| Essai | Renouvellements confirmés / objectif | T2 final (ms) | T3 (ms) | T4 commun, début puis confirmation (ms) | Continuité | Verdict intégré |
|---|---:|---:|---:|---:|---|---|
| C13 | 31/31 | 696,930–696,944 | 1059,224 | indét. | FAIL | INCONCLUSIVE |
| C15 | 31/31 | 723,768–723,778 | 1119,754 | 939,644–2120,307 | FAIL | INCONCLUSIVE |

Les intervalles et délais de ce tableau partent de la décision finale. T2 encadre la mise à jour signée, T3 est la première perte compatible et T4 exige un refus stable des quatre flux de la cible. Un créneau fermé sans écriture ne prouve aucun blocage réseau.

## Connexions persistantes de la cible

| Essai | Direction | Fermés sans émission sur 120 s | Première réussite après reprise (ms) | Dernier envoi réussi avant ou après T0 final (ms) | Dernière réponse (ms) | Réceptions différées | Échos reçus après échec client |
|---|---|---:|---:|---:|---:|---:|---:|
| C13 | client → cible | 473 | aucune observée | -138119,148 | -138118,200 | 0 | 0 |
| C13 | cible → client | 479 | aucune observée | -138121,204 | -138119,968 | 0 | 0 |
| C15 | client → cible | 0 | 1044,094 | -59,919 | -59,340 | 48 | 54 |
| C15 | cible → client | 0 | 195,758 | 189,934 | 191,437 | 48 | 52 |

La première réussite est comptée pour une opération démarrée après la borne haute du rétablissement, avec la marge temporelle de 5 ms. Le dernier envoi réussi correspond à un résultat client à temps. Une réponse tardive peut survenir après la dernière réussite. Les réceptions différées concernent les écritures effectuées pendant le refus et reçues après la réouverture. Les échos après échec client couvrent les 216 s. Une réception TCP ne démontre aucune exécution métier.

Chaque branche compte une seule acquisition. La sonde, les identités de signature et le journal ont changé ensemble. Les anciennes branches réutilisaient leurs journaux. Les nouvelles démarrent sur des autorisations indépendantes. Cette comparaison descriptive ne sépare pas les effets de ces changements et ne permet pas de calculer un intervalle de confiance entre acquisitions.

C12 reste une interruption technique sans distribution du plan. Son retrait signé précède C13.
