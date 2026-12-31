# Rang 08 · reprise et lecture des deux bras HTTP05

Les [conditions du plan HTTP05](../../README.md) et les contrôles de décision, de placement, d’horloge, de trafic et d’exclusivité restent identiques. Chaque exécution garde son propre UID et ses preuves. Seuls deux bras utilisant les mêmes images dans une même édition peuvent former une paire.

| Édition | Bras 1 · NeuVector | Bras 2 · TRG | Traitement |
|---|---|---|---|
| H5 | Recevable isolément | Rupture de cohérence avant le trafic | Archives conservées. Aucun mélange avec une autre édition. |
| H5M | Dépassement du temps de lecture sous trafic | Non lancé | Incident technique. Instantané de secours sans inventer la sortie originale. |
| H5R | Nouvelle identité | Nouvelle identité | Même contrôle de cohérence préalable dans les deux bras. |

Le [contrôle de concordance](../equal/JOIN08.md) vérifie que le journal et l’ancre désignent la même décision avant l’ouverture de la mesure. Cette vérification a passé la préparation H5M. Le lecteur a ensuite signalé `TimeoutError: The read operation timed out`. Le plan de contrôle a signalé lui aussi un dépassement de délai. Une opération de sauvegarde était concomitante. La chronologie ne démontre pas qu’elle a causé le défaut. La reprise H5R a évité tout autre appel de gestion du banc pendant le trafic.

La copie de secours H5M documente la panne. La valeur de sortie originale est inconnue. Le code de classement technique ne remplace pas cette valeur. Le [lecteur](match08.py) vérifie l’empreinte des deux copies du secours et de son journal, la signature, les identités et la filiation des parents, puis applique aux nouveaux bras le rejeu de la paire. La sélection porte sur la complétude, sans test de signe de l’effet.

Rejeu public depuis `experiments/trg-3-2-aks` avec Python et cryptography.

```sh
python3 -I -B neuvector/http05/retry/rescue8/match08.py review --public --pair 8 --out results/nominal05r --check
python3 -I -B results/h5pairs/bilan.py --final --check
python3 -I -B results/h5pairs/paired.py --check
```

Le rejeu complet des signatures et des copies nécessite l’accès aux répertoires privés de l’opérateur.

```sh
python3 -I -B neuvector/http05/retry/rescue8/test08.py --tools "$H5R"
python3 -I -B neuvector/http05/retry/rescue8/match08.py review --original "$H5" --tools "$H5R" --retry-tools "$H5M" --captures "$CAPTURES" --aks "$AKS31" --pair 8 --out results/nominal05r --check
```
