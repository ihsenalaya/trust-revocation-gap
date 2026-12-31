# Adaptive Medium sur AKS, variante H

**Les 24 retraits sont détectés en moins de 10 s. Le gain de H face à G sur la confirmation API de Medium reste indéterminé sur les deux blocs.** Sur h07, H reste plus lente que la référence HG de 107 à 695 ms. Les résultats incluent ce contre-exemple. [Plan](PLAN.md) · [Rejeu](REJEU.md) · [Reçu d’exécution et d’arrêt](receipt.json).

## Confirmation API observée

Délai moyen restreint à 30 s depuis la publication, quatre retraits Medium par cellule. Bornes de mesure en secondes, sans inférence statistique. Le même stimulus a été soumis lors de sessions distinctes. Seuls les deux bras H ont été acquis ici. Aucun ajout aux 88 essais AKS.

| Bloc | HG | E | F | G | H | H moins G |
|---|---:|---:|---:|---:|---:|---:|
| [h07](h07.csv) | 1,002–1,299 | 5,148–5,452 | 3,509–3,795 | 1,509–1,785 | 1,406–1,697 | −0,380 à +0,188 |
| [h09](h09.csv) | 3,742–4,045 | 2,976–3,274 | 3,363–3,667 | 4,098–4,375 | 3,843–4,134 | −0,532 à +0,036 |

En Medium à 5 s, H et G ont les mêmes comptes sur h07 (4/4) et h09 (2/4). Sur h09, HG en confirme 3/4. Les écarts H moins G incluent également zéro en High et Low sur chaque bloc. Ces observations ne démontrent pas l’équivalence. H améliore le délai Low par rapport à HG sur les deux blocs. Sur h09, H présente 0/36 intervalles Low au-delà de 9 s contre 16/36 pour HG.

## Cadence et limites

H raccourcit la période Medium de 6 050 à 6 025 ms, [minimum entier admissible](../hg07/DIAGNOSTIC.md) aux périodes High et Low de G. Il reste 48 GET Medium dans chaque fenêtre nominale. Sur les 52 intervalles par bloc, la réduction cumulée théorique est de 1 300 ms. L’attente cumulée en file augmente de 397 ms sur h07 et diminue de 163 ms sur h09. Les cumuls observés des intervalles diminuent de 967 et 1 440 ms. Ce sont des sommes sur quatre artefacts et toute la série de contrôles, distinctes du délai de détection par événement.

Le [diagnostic des écritures de statut](put.csv) relie chaque retrait au PUT correspondant par version de ressource. Sur les deux blocs, H est plus tôt que G pour 8/8 PUT Medium. Les bornes de la réduction moyenne sont de 105–136 ms sur h07 et 238–268 ms sur h09. Ces fenêtres bornent la requête d’écriture. L’instant interne de persistance reste inconnu. Les PUT High et Low sont aussi plus tôt sur 8/8 cas chacun malgré des périodes inchangées. Un effet propre au changement de période ne peut être séparé des variations de phase et de session.

## Coûts et complétude

| Bloc H | GET source en 72 s | Pics sur 60 / 72 s | Intervalles > 9 s High, Medium, Low | Appels Kubernetes | CPU du processus (s) | RSS final (octets) |
|---|---:|---:|---|---:|---:|---:|
| [h07](gets-h07.csv) | 140 | 116 / 144 | 0/64, 0/52, 0/36 | 700 | 0,27 | 39 583 744 |
| [h09](gets-h09.csv) | 136 | 116 / 144 | 0/60, 0/52, 0/36 | 680 | 0,33 | 38 928 384 |

Les pics incluent les deux bords de la trace de 164 GET par bloc. Au total, 0/300 intervalles supérieurs à τ et aucun bord droit manquant. Les 481 lectures de préqualification par bras ont donné des amplitudes de 2 032 et 2 473 ns. Les deux collecteurs ont tourné successivement sur le même nœud. Les deux archives par bras ont été relues à l’identique, les 18 objets temporaires par bras retirés et l’arrêt AKS confirmé. Les [résumés](proof/) sont expurgés. Le rejeu complet des signatures et des contrôles d’identité requiert les données privées.
