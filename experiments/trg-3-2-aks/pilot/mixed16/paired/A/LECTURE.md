# Nœud A · C14 et C16

Chaque essai programme 864 créneaux par flux, dans deux sens et deux modes TCP, pour la cible et le témoin. Les échecs ci-dessous sont ceux des 120 s suivant la borne haute signée du rétablissement. Les opérations aux limites de cette fenêtre restent séparées.

| Flux | idle01 | Variante applicative | Écart des taux (points) | Sensibilité aux frontières (points) |
|---|---:|---:|---:|---:|
| Cible, nouvelles | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |
| Cible, persistantes | 0/960 | 4/960 | +0,417 | +0,417 à +0,417 |
| Témoin, nouvelles | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |
| Témoin, persistantes | 0/960 | 0/960 | +0,000 | +0,000 à +0,000 |

## Retrait temporaire et réouverture

| Essai | T2 du retrait (ms) | T2 du rétablissement (ms) | Refus stable sur les flux cible | Requêtes écrites sous refus | Reçues sous refus | Reçues après rétablissement | Réception à la frontière |
|---|---:|---:|---:|---:|---:|---:|---:|
| C14 | 711,788–711,802 | 720,456–720,469 | 2/4 | 104 | 0 | 104 | 0 |
| C16 | 713,638–713,658 | 704,507–704,520 | 2/4 | 96 | 0 | 96 | 0 |

Chaque délai T2 part de la décision correspondante. Le décompte des refus stables exclut une perte apparente suivie d’une réception différée. Les écritures sont comptées sur les deux sens et les deux modes. Une écriture locale peut rester dans le tampon TCP.

## Retrait définitif

| Essai | Renouvellements confirmés / objectif | T2 final (ms) | T3 (ms) | T4 commun, début puis confirmation (ms) | Continuité | Verdict intégré |
|---|---:|---:|---:|---:|---|---|
| C14 | 31/31 | 690,745–690,760 | 1091,315 | 911,597–2093,530 | FAIL | INCONCLUSIVE |
| C16 | 31/31 | 737,392–737,406 | 1119,977 | 940,173–2121,149 | FAIL | INCONCLUSIVE |

Les intervalles et délais de ce tableau partent de la décision finale. T2 encadre la mise à jour signée, T3 est la première perte compatible et T4 exige un refus stable des quatre flux de la cible. Un créneau fermé sans écriture ne prouve aucun blocage réseau.

## Connexions persistantes de la cible

| Essai | Direction | Fermés sans émission sur 120 s | Première réussite après reprise (ms) | Dernier envoi réussi avant ou après T0 final (ms) | Dernière réponse (ms) | Réceptions différées | Échos reçus après échec client |
|---|---|---:|---:|---:|---:|---:|---:|
| C14 | client → cible | 0 | 214,075 | 161,871 | 162,997 | 52 | 53 |
| C14 | cible → client | 0 | 214,428 | 161,088 | 163,344 | 52 | 53 |
| C16 | client → cible | 0 | 1277,011 | -57,322 | -56,665 | 48 | 54 |
| C16 | cible → client | 0 | 246,231 | -59,850 | -56,172 | 48 | 50 |

La première réussite est comptée pour une opération démarrée après la borne haute du rétablissement, avec la marge temporelle de 5 ms. Le dernier envoi réussi correspond à un résultat client à temps. Une réponse tardive peut survenir après la dernière réussite. Les réceptions différées concernent les écritures effectuées pendant le refus et reçues après la réouverture. Les échos après échec client couvrent les 216 s. Une réception TCP ne démontre aucune exécution métier.

Chaque branche compte une seule acquisition. Chaque essai commence avec un nouveau journal. Les identités de signature, la sonde, la publication locale de reçus signés et le contrôle de leur montage changent ensemble. Le mécanisme de reprise de l’agent reste inchangé. Cette comparaison descriptive ne sépare pas les effets de ces changements et ne permet pas de calculer un intervalle de confiance entre acquisitions.

Ces tableaux mesurent exclusivement le transport. Le journal applicatif distinct permet de distinguer les opérations acceptées ou refusées. Un écho après expiration du délai client ne prouve aucune acceptation. Un T2 signé ne prouve pas à lui seul un refus réseau.
