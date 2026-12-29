# TRG sur kind · Contrôle du 29 décembre 2026

**380/420 résultats principaux, 39/39 contrôles supplémentaires et 14/16 qualifications.** P2 reste en attente. L’écart d’horloge dépasse la limite. Le pilote initial et la préqualification de reprise ne donnent aucune mesure d’effet réseau.

[Rapport et figures](RAPPORT_TRG_KIND_FR.md) · [Avant et après](STATUS.md) · [Validation](VALIDATION.md) · [Rejeu du ZIP](REJEU.md)

- La correction de [P1/P4](checks/correction-p14.json) rétablit 30 verdicts défavorables omis dans la synthèse. Le registre d’origine, les mesures et les effectifs restent identiques.
- Le [nouveau vérificateur de P2](analyse/p2/REJEU.md) reproduit l’incident sur les observations pseudonymisées. Les [481 lectures de préqualification](export/prequalification/releves.csv) couvrent deux minutes.
- La [file restante](export/missing.csv) comprend dix blocs. Les [qualifications](export/qualifications.csv) et [contrôles supplémentaires](export/supplementary.csv) sont séparés du [plan principal](export/coverage.csv).

Avec Python 3.12.16 sous Linux, depuis ce répertoire ou une extraction neuve du ZIP, utiliser les commandes suivantes.

```bash
sha256sum --quiet -c SHA256SUMS
python3 -I -B analyse/tests_publics.py
python3 -I -B verify.py
```

Les deux premiers contrôles doivent rendre 0. Le dernier rend **2** pour cette livraison partielle. Un code 3 indique une incohérence. Aucune commande ci-dessus n’accède au lab.
