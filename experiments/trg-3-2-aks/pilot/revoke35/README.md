# TRG 3.2 — retrait conservatoire avant confirmation finale

[Plan](DESIGN.md) · [Comparaison](comparison.csv) · [Résultats détaillés](integrated.csv) · [Opérations par flux](flows.csv) · [GET Kubernetes](gets.csv) · [Traces](proof/)

**Le filtre se ferme plus tôt sur les deux nœuds, mais une fenêtre d'exposition subsiste.** Le contrôle primaire ne détecte plus de réponse réussie pour un départ après la décision. Sur TCP persistant, les deux sondes à 20 ms détectent encore 12 réponses réussies sur 762 départs strictement après la décision et aucune réception sur les 750 départs strictement après la garde. Le constat dépend donc de la résolution et des flux observés.

## Mesures réelles sur AKS

La série précédente compare les lectures successives et parallèles dans [quatre paires intégrées](../revoke34/README.md). La fermeture conservatoire ajoute deux validations distinctes, une par nœud. Les contrôles, cibles et journaux sont propres à chaque essai. Les écarts entre ces séries sont descriptifs. Le nombre d'essais est insuffisant pour extrapoler à d'autres déploiements.

| Indicateur | Série, 4 essais | Parallèle, 4 essais | Parallèle et garde, 2 essais |
|---|---:|---:|---:|
| Fermeture conservatoire médiane | sans objet | sans objet | 51,54 ms |
| Activation finale médiane T2 | 113,19 ms | 92,70 ms | 94,04 ms |
| Succès primaires après décision + 5 ms | 16/240 | 16/240 | 0/120 |
| Succès auxiliaires après décision + 5 ms | 48/1 526 | 40/1 522 | 10/760 |
| Succès auxiliaires après décision, sans marge | 50/1 528 | 42/1 524 | 12/762 |
| Succès témoins primaires | 448/448 | 448/448 | 224/224 |
| Succès témoins auxiliaires | 1 400/1 400 | 1 400/1 400 | 700/700 |

Les deux premières versions attendent la validation complète avant retrait. Dans la troisième, l'agent peut retirer le droit courant avant de terminer les contrôles de la nouvelle génération. La garde et T2 sont deux événements mesurés distincts. La médiane T2 de 94,04 ms inclut le travail de la garde. Aucun bénéfice de celle-ci sur la durée de validation finale n'est démontré.

| Temps depuis la décision du contrôleur | A | B |
|---|---:|---:|
| Dernière réponse auxiliaire réussie | 44,58 ms | 48,71 ms |
| Carte relue avec l'ancien droit désactivé | 51,73 ms | 51,34 ms |
| Début stable auxiliaire après garde | 64,34 ms | 68,46 ms |
| Carte relue avec la nouvelle génération révoquée | 97,45 ms | 90,62 ms |
| Confirmation auxiliaire des cinq refus après garde | 324,34 ms | 328,46 ms |
| Début stable primaire après garde | 304,40 ms | 79,04 ms |
| Début stable primaire selon le T2 historique | 304,40 ms | 328,59 ms |
| Confirmation primaire selon le T2 historique | 1 485,30 ms | 1 509,36 ms |

**Frontières temporelles.** Les [bornes de la garde](guard_boundaries.csv) utilisent les départs après la borne haute de relecture. Sans marge, aucune réception sur 120 départs primaires et 750 auxiliaires après cette borne. Avec la marge historique de 5 ms, les dénominateurs sont 116 et 750. Sur A, les quatre premiers départs primaires après la garde tombent dans cette marge. Le vérificateur doit attendre le créneau suivant. Les [bornes de la confirmation finale](boundaries.csv) et le seuil strict de 200 ms restent inchangés. Les deux débuts stables primaires selon T2 dépassent ce seuil. Les instants de début stable sont calculés rétrospectivement.

**Attribution.** Entre garde et application finale, les compteurs d'entrée et de sortie enregistrent 5 et 4 rejets sur A, 4 et 4 sur B. Les compteurs de passage ne progressent plus après la garde. Les deux validations TCP de la garde sont positives. Les deux verdicts historiques complets restent INCONCLUSIVE. Les rejets commencent avant T2, et le compteur SYN entrant reste nul avec la NetworkPolicy également active. L'effet exclusif du programme eBPF sur chaque refus est indéterminé. Les traces ne démontrent ni coupure instantanée à la décision ni arrêt des processus.

## Correctif et limites

[guard.go](guard.go) s'exécute dans le même écrivain que la réconciliation. La première lecture du journal doit être authentifiée et son retrait enregistré. L'agent vérifie l'ancienne autorisation active et liée au Pod, la génération suivante, la fraîcheur, le périmètre et le cgroup. Il ne fait que retirer le droit courant. Une notification seule ne déclenche aucune écriture de la carte. Les lectures de l'évaluation, du canal, de l'ancre et du journal final restent obligatoires pour confirmer la nouvelle génération. Les deux essais ont abouti à REVOKED/applied.

L'image de mesure appelle ce contrôle dans le lecteur intégré avec de vrais liens temporaires et une carte noyau relue. Elle signe une preuve spécifique à la garde ainsi que les deux rapports usuels. La variante compilée pour l'agent à liens épinglés passe par son chemin natif de refus. Seule la variante de laboratoire est chronométrée. Ces essais ne mesurent pas la disponibilité en panne, le traitement applicatif après réautorisation ou les autres protocoles réseau.

[Détachement](detachment.csv) et [nettoyage](scope.csv) vérifiés sur les deux mêmes démarrages de nœuds. L'observateur voit zéro, deux, puis trois fois zéro programme sur les cgroups encore vivants. Les quatre ouvertures directes des liens par ID sont refusées avec EPERM. La destruction générale des objets noyau reste invérifiable par ce moyen. Les deux essais n'ont pas créé d'épingle et les 46 objets inventoriés ont été retirés. Aucun redémarrage du cluster n'a servi de preuve.

## Rejeu

Les dossiers voisins revoke32, revoke33 et revoke34 du même commit sont nécessaires.

```sh
sha256sum --quiet -c SHA256SUMS
sha256sum --quiet -c FROZEN.sha256
python3 -IB replay35.py
python3 -IB test_replay35.py
python3 -IB compare.py
```

[Audit privé](audit35.py) vérifie la signature de la garde avec la clé des rapports, la filiation, l'identité, les bornes, la génération et le refus. Il complète le vérificateur privé de la version précédente. Les exportations permettent le recalcul des mesures, les identifiants et les signatures d'origine restent en privé. Pour la [construction](build.sh), reprendre les entrées de [revoke34](../revoke34/README.md) et utiliser une sortie neuve avec `CLANG=clang-15 bash build.sh "$SORTIE2/agent/agent32" "$SORTIE35"`. Image par [digest](image.txt), agent compilé `cd84af4874215888b2beb6f580b4dab23c6852bae5e69fb80bc127290deaa5de`, exécutable de mesure `92eb168a6c3223600845fc47ff71d62c45bd50c147c30a07b286f00c2b704a36`. Le filtre, la sonde et l'opérateur restent identiques aux versions précédentes.
