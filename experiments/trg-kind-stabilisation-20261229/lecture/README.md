# TRG sur kind · Synchronisation WSL et qualification de P2

**380/420 résultats principaux, 39/39 contrôles supplémentaires et 14/16 qualifications.** P2 reste en attente. L’amplitude UTC moins horloge monotone est passée de 105,736007 à 8,576486 ms sur 120 secondes après l’arrêt temporaire du régulateur Ubuntu. Le seuil de 5 ms n’est pas franchi. Le lanceur a quitté la préqualification au code 75. Aucune nouvelle tentative n’a été ouverte.

[Rapport et figures](RAPPORT_TRG_KIND_FR.md) · [État de la campagne](STATUS.md) · [Validation](VALIDATION.md) · [Rejeu du ZIP](REJEU.md)

- La correction de [P1/P4](checks/correction-p14.json) rétablit 30 verdicts défavorables omis dans la synthèse. Le registre d’origine, les mesures et les effectifs restent identiques.
- Les [quatre diagnostics](synthese/diagnostic/DIAGNOSTIC.md) rapprochent les appels observés dans le noyau et les écarts d’horloge. Les traces montrent des appels répétés à settimeofday par initd. Le [registre de préqualification](synthese/prequalification/sessions.csv) garde les deux fenêtres complètes.
- Le [rejeu P2](analyse/p2/REJEU.md) reproduit l’incident du pilote initial. Les [liens vers le journal](checks/journal.json) distinguent l’incident des deux contrôles d’admission. Aucune efficacité réseau ne peut encore être chiffrée.
- La [file restante](export/missing.csv) comprend dix blocs. Les [qualifications](export/qualifications.csv) et [contrôles supplémentaires](export/supplementary.csv) sont séparés du [plan principal](export/coverage.csv).

Avec Python 3.12.16 sous Linux, depuis ce répertoire ou une extraction neuve du ZIP, utiliser les commandes suivantes.

```bash
sha256sum --quiet -c SHA256SUMS
python3 -I -B analyse/tests_publics.py
python3 -I -B verify.py
```

Les deux premiers contrôles doivent rendre 0. Le dernier rend **2** pour cette livraison partielle. Un code 3 indique une incohérence. Aucune commande ci-dessus n’accède au lab.
