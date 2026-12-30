# P5 sur AKS · quatre paires sur soixante

Le 30 décembre 2026, trois nouvelles paires ont complété la première. Les huit bras ont détecté les **96 changements sur 96** au plus tard à 10 s. Le rejeu des deux copies a vérifié 192 signatures, deux versions par artefact. Le délai observé est celui du POST de révocation jusqu'à la lecture de l'état. L'action audit ne mesure ni quarantaine réseau ni arrêt d'un processus.

## Acquisition

| Paire | Ordre | GET Uniform | GET Adaptive | Détections | Amplitude cumulée |
|---|---|---:|---:|---:|---:|
| 120-07 · H31 | A puis U | 144 | 140 | 24/24 | 2 464 ns |
| 120-23 · HC | U puis A | 144 | 140 | 24/24 | 4 186 ns |
| 120-25 · HC | U puis A | 144 | 144 | 24/24 | 2 785 ns |
| 120-26 · HC | A puis U | 144 | 144 | 24/24 | 5 398 ns |

Les trois nouvelles paires ont leurs propres évaluations et sources signées. Les cibles inertes ont été conservées entre rangs. Le [premier essai](../h31-20261230/RESULTATS_FR.md) et la [continuation](../../hc/PROTOCOL.md) utilisent deux assemblages instrumentaux distincts. Le cumul de couverture repose sur huit lignes différentes du plan de version source 1.0, les mêmes stimuli par paire et le même traitement AKS-3.1-multi. Les statistiques sont descriptives. Les autres séries restent hors de ce calcul.

## Délai de détection et coût

| Classe | Adaptive à 5 s | Uniform à 5 s | GET A / U | Différence de délai A − U |
|---|---:|---:|---:|---:|
| High | 16/16 | 12 à 14/16 | 248 / 192 | −1,028 à −0,444 s |
| Medium | 13/16 | 13 à 14/16 | 192 / 192 | +0,013 à +0,616 s |
| Low | 11/16 | 14/16 | 128 / 192 | +0,518 à +1,121 s |
| Ensemble | 40/48 | 39 à 42/48 | 568 / 576 | −0,165 à +0,431 s |

Les intervalles reflètent les bornes temporelles des sondes. Pour chaque classe, moyenner les bornes dans chaque bras, soustraire la borne haute opposée pour le minimum et la borne basse pour le maximum, puis moyenner les quatre contrastes. Les événements d'une même paire restent dépendants. Les bornes présentées ne sont pas des intervalles de confiance. Voir les [contrastes par paire](contrastes.csv) et [comptes par classe](classes-cumul.csv).

Le gain de High s'accompagne d'un coût de latence en Low. **Contre-exemple** sur 120-25, à 144 GET par bras, le délai moyen d'Adaptive dépasse celui d'Uniform de 1,028 à 1,614 s. Sur 120-26, la différence s'inverse. Aucun avantage global établi. Les réglages de fraîcheur diffèrent, 9 s pour Adaptive et 6 s pour Uniform. En Low, 144 des 144 intervalles corroborés d'Adaptive dépassent strictement son τ. Cette métrique de cadence ne date pas la fin d'exécution d'un workload. Les durées de 72 s limitent la portée des conclusions.

Les compteurs et les GET nominaux concordent sur 8/8 bras, ainsi que les comptes entre relevés. Sur ces quatre paires seulement, l’écart symétrique est de 1,399 %. La condition de coût comparable reste à juger après les 30 paires à ce budget. Les 1 020 erreurs HTTP 404 des six bras HC sont toutes liées à la lecture facultative du sélecteur d'injection de panne absent. Les conserver dans les coûts de transport.

## Contrôle des échéances

Sur la [première paire](echeances.json), les 36 intervalles de la classe Low sous Adaptive dépassent 9 s. Les 156 intervalles sous PeriodicUniform dépassent 6 s. Dans les deux cas, la file fixait l'échéance en ajoutant la période à la **fin** du traitement précédent. Le rejeu des décisions de file et des lectures source distingue cette durée du retard de redistribution et de la variation du temps d’accès à la source. Les GET de preuves et les appels à l’API Kubernetes ont des périmètres différents. Le [correctif](../../multitrust/fleet/queue.go) est évalué séparément, sans modifier ces huit résultats.

## Provenance

Les huit bras n'ont ni doublon scientifique ni censure. Pour les trois dernières paires, le lanceur a demandé le démarrage à 12 h 54 UTC et l'arrêt à 13 h 20 UTC. Azure a confirmé l'arrêt à 13 h 22 min 43 s UTC. Deux nœuds arrêtés, aucune VM auxiliaire et aucun groupe ACI.

[CSV cumulatif](cumul-p5-20261230.csv) · [Six bras HC](p5-20261230.csv) · [Détail](classes.csv) · [Rejeu](rejeu.json) · [Provenance](scelles.json) · [Énergie et sécurité](puissance.json) · [Couverture](bilan.csv).

Depuis experiments/trg-3-1-aks, vérifier `sha256sum --quiet -c runs/hc-20261230/SHA256SUMS`. Sous l'identité autorisée, consulter `./hc/receipt.ps1` et `./hc/review.ps1 -Action Read`. Les preuves binaires sensibles restent dans les deux comptes Azure. Le registre cumulatif relie exclusivement les deux bras complets de chaque paire aux verdicts vérifiés. Les sauvegardes privées conservent les étapes de diagnostic.
