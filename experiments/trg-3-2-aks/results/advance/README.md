# Adaptive88E · six reprises ciblées sur AKS

Les deux sauvegardes de chaque essai ont été comparées et relues. La comparaison réutilise le stimulus de chaque bras HG. Elle ne modifie aucun résultat historique. Les blocs ont été choisis parce qu’ils présentaient des dépassements Low. Ces réexécutions ne constituent pas une estimation du taux de défaut sur une population indépendante.

| Classe | HG, intervalles au-delà de τ | E, intervalles au-delà de τ | Retraits détectés en 10 s, E |
|---|---:|---:|---:|
| High | 0/533 | 0/522 | 24/24 |
| Medium | 0/408 | 0/368 | 24/24 |
| Low | 135/280 | 0/296 | 24/24 |

Les seuils restent 9 s à 120 GET/min et 6 s à 180 GET/min. Les intervalles sont calculés sur les fins de lecture par artefact. Aucun bord droit ne manque. Pour trois intervalles, l’analyse détaillée ne peut pas rattacher tous les événements internes de file. Ils sont conservés dans le calcul de fraîcheur. Les six traces complètes satisfont les plafonds de GET source sur les fenêtres glissantes de 60 et 72 s. Ces plafonds ne couvrent pas les appels d’administration Kubernetes.

| Bloc | GET/min | GET source en 72 s | Pic glissant 60 / 72 s | Appels Kubernetes | Intervalles mesurés |
|---|---:|---:|---:|---:|---:|
| [h05](h05.csv) | 180 | 208 | 180 / 215 | 1040 | 220 |
| [h06](h06.csv) | 180 | 208 | 180 / 214 | 1043 | 220 |
| [h07](h07.csv) | 120 | 140 | 119 / 144 | 696 | 152 |
| [h08](h08.csv) | 180 | 211 | 180 / 214 | 1058 | 223 |
| [h09](h09.csv) | 120 | 137 | 120 / 144 | 685 | 149 |
| [h10](h10.csv) | 180 | 210 | 180 / 215 | 1056 | 222 |

**Détection et fraîcheur diffèrent.** Sur h07, le délai moyen restreint Medium passe de 1,002–1,299 s à 5,148–5,452 s. Les quatre retraits interviennent 0,58 à 2,17 s après la lecture précédente et attendent 4,67 à 6,27 s la suivante. Le départ du PUT suit le départ du GET de 0,46 à 0,57 ms. Le [rapprochement](phase07.json) localise donc l’essentiel du délai avant le GET. Sur h09, le délai diminue de 3,742–4,045 à 2,976–3,274 s. D’autres régressions sont visibles en High sur h05, Medium sur h06 et Low sur h10. Ces intervalles sont des bornes temporelles, sans interprétation en termes de confiance statistique.

Le [rejeu consolidé](replay.json) est produit par [series.py](../../adaptive/advance/series.py) sur les six synthèses privées vérifiées. Les CSV incluent les empreintes des archives des deux versions. Le [diagnostic](../../adaptive/fair/diagnose.py) utilise une projection privée des événements de retrait et de lecture, extraite après concordance des deux archives. Les résultats d’une autre version ne sont jamais intégrés aux six lignes ci-dessus.
