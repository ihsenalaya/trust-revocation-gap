# Redémarrage du contrôleur et fin de la terminaison

**L’état intermédiaire est corrigé après la reprise. Le délai final ne s’améliore pas sur cette répétition.** Chaque ligne du [CSV](comparison.csv) correspond à une acquisition distincte du profil p4-b01-default sur AKS, hors des 88. Même délai de grâce, contrôleur redémarré dans le même Pod, ancien renouvellement de génération 7 encore frais face au retrait signé de génération 8. Les nœuds ont été renouvelés entre les deux séries. L’effectif ne permet pas de séparer le coût du code de la variation du laboratoire.

| Mesure | [Avant](../FRESH_FR.md) | [Après](after.json) |
|---|---:|---:|
| Observations du canal après redémarrage | 9 failed, 7 applied | 9 pending, 7 applied |
| PUT du canal après redémarrage | 22 | 2 |
| Déploiement sans Pod, s depuis la décision | 31,680–31,944 | 31,660–31,922 |
| Dernière écriture applied, s depuis la décision | 32,021–32,034 | 32,261–32,295 |
| Délai du dernier PUT après disparition API, ms | 80–350 | 342–631 |
| Nouveaux UID / nouvelles instances Linux | 0 / 0 | 0 / 0 |
| Défi initial de stabilité du canal | INCONCLUSIVE | INCONCLUSIVE |

Le [correctif](../../p14/fast/drain.go) maintient le retrait et publie pending pendant la terminaison vérifiée des deux identités initiales. L'écriture de retrait avant le redémarrage porte encore failed. Le contrôle distinct de terminaison a réussi après reprise. La sortie Linux est bornée entre 31,261 et 31,525 s. La première lecture de l'ancien renouvellement a lieu alors que le bail reste valide. La génération n'est pas revenue à 7. Le défi historique exige un canal invariant, d'où le maintien de son verdict. Les quatre lectures supplémentaires de la variante ne justifient aucune promesse de gain de latence.

Le [lecteur](../../p14/fast/fast.py) vérifie les deux répliques, les identités, les signatures et les bornes temporelles. Le [recalcul](recalculate.py) reprend séparément les lectures et écritures pour les deux variantes. Les intervalles d'incertitude encadrent des lectures, sans constituer des intervalles de confiance. L'origine est encadrée de t0 au commit. L'écart entre dernière écriture et disparition est calculé directement à partir de ces deux événements. Les données privées restent dans Azure. [Séries et empreintes](comparison.json).
