# État opérationnel du 28 décembre 2026

**Suspendu avant création.** Au relevé de 17 h 38 min 58 s UTC, C dispose de 1 406 Mio entiers, à 206 Mio du seuil d’arrêt. La RAM disponible dépasse le minimum. Il manque 2 690 Mio au premier départ et 10 882 Mio au seuil du second, à remesurer séparément.

| Voie | Principales nouvelles | Compléments | Qualifications | État du contrôle |
|---|---:|---:|---:|---|
| kindnet | 0 / 196 | 0 / 39 | 0 / 14 | Vérification de départ 75, filtre 2 |
| P2 isolée | 0 / 40 | Hors plan | 0 / 2 | Retrait de kindnet requis et espace insuffisant, filtre 2 |
| Cumul historique et nouveau | 184 / 420 | 0 / 39 | 0 / 16 nouvelles | Contrôle global 2 |

Les deux pilotes P2 relèvent d’une seule condition dans le filtre. Les 14 qualifications kindnet comprennent sept pilotes initiaux, trois montées en charge et quatre calibrations. La liste détaillée est dans [qualifications.csv](export/qualifications.csv).

Aucune collecte active ni cible nouvelle au dernier contrôle. Aucun reçu de sauvegarde ou de retrait d’un nouveau cluster n’est applicable. Les reçus des sorties 75 antérieures sont identifiés dans [le rapprochement](inventory/reconciliation.json). Les 30 issues scientifiques défavorables restent comptées. Les six invalides restent visibles.

## Prochaine action

Obtenir au minimum 4 096 Mio réels sur C, puis dans Ubuntu WSL2, uniquement sur cible encore vacante et sans suite intervenue depuis le bilan, lancer le bloc suivant.

```bash
cd "$HOME/trg-azure/reprise-20261228t1721z-5862ed5/v2.1/trg-kind-20261228t1329z-3b4e2d1" &&
bash tools/resume.sh kindnet check &&
bash tools/resume.sh kindnet collect
```

La [recette](REJEU.md) couvre les cibles existantes, le rejeu sous verrou, la reprise de tranche et les conditions du passage à P2. Ne pas exécuter de clôture automatique. Les conclusions et les limites sont dans le [bilan scientifique](RAPPORT_TRG_REPRISE_FR.md).
