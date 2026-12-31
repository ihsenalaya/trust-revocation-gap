# C21 – la lecture anticipée aboutit à un refus temporaire

[Projection signée expurgée](lag21.csv) · [Opérations](C21/operations.csv) · [Chronologie](C21/reauthorization.csv) · [Verdict](C21/timing.json)

Le reçu 155 a bien lu la nouvelle génération 38 entre 93,676 et 147,794 ms après la décision, puis inscrit un refus temporaire sur la carte entre 165,311 et 165,319 ms. Le bit Pending est actif. Ce chemin est compatible avec un canal encore en attente ou un canal déjà appliqué dont le statut de la ressource ne confirmait pas encore la décision. Les réponses individuelles ne sont pas dans l’archive. La première observation indépendante du canal appliqué est entre 440,776 et 447,632 ms sur les horloges UTC. Elle ne permet pas de trancher entre ces explications. Le reçu 156 relit la génération 38 de 619,186 à 673,374 ms puis l’autorise entre 686,954 et 686,960 ms, avec la même preuve et la même échéance. Le délai de 606,77 ms depuis l’accusé du journal concerne la lecture qui a abouti à l’autorisation.

La boucle vérifie les besoins de reprise avant de lancer la lecture supplémentaire. L’indice de reprise créé lors de cette lecture est effacé par le prochain cycle normal. Parmi les 297 rapports signés pendant 216 s, 81 s ont deux rapports, contre zéro pour C19. Le [nombre de GET logiques estimé](C21/agent-api.csv) augmente de 891 pour les cycles complets. Le nombre de requêtes effectivement arrivées à Kubernetes et le CPU de l’agent ne sont pas disponibles.

## Exposition du défaut de cohérence

Sur 3 456 opérations cibles, 2 248 ont été reçues. Sur 2 136 exécutions, **90** ne respectent pas le critère indépendant de génération au moment de la vérification applicative. Elles concernent 23 renouvellements consécutifs de confiance, chacun de génération g à g + 1. L’émetteur et le destinataire ont tous deux observé le même ancien permis encore valide dans le temps. La carte avait déjà changé de génération. 28 opérations avaient démarré avant cette modification et 62 après. Toutes les vérifications applicatives ont eu lieu après la borne haute de mise à jour, entre 0,143 et 13,173 ms plus tard, médiane 5,085 ms. La violation est réelle au regard du critère de cohérence. Les deux générations étaient autorisées et ce décompte ne mesure donc pas des communications pendant le retrait.

La carte est remplacée avant la signature, la persistance du rapport et le renommage du fichier de permis. Le renommage atomique empêche de lire un fichier partiel. Il laisse un intervalle pendant lequel le fichier précédent reste visible alors que la carte est déjà à jour. La trace ne mesure pas l’instant du renommage ni le temps propre de chaque écriture. L’écart par rapport à C19, où le même contrôle n’a signalé aucune incohérence, ne suffit pas à isoler la contribution de la charge, du changement de machine ou du déphasage des sondes.

| Fenêtre de la cible | Opérations | Succès transport | Exécutions | Exécutions avec discordance |
|---|---:|---:|---:|---:|
| Depuis la décision de réautorisation | 2 000 | 1 991 | 1 988 | 86 |
| 120 s selon les créneaux de la sonde | 1 920 | 1 919 | 1 916 | 82 |
| Total de la trace | 3 456 | 2 139 | 2 136 | 90 |

Ces populations se chevauchent. Le délai de rétablissement doit conserver les douze absences de service. Aux séquences 89 et 90, huit échecs de transport précèdent l’autorisation effective. À la séquence 91, entre 3,30 et 3,45 ms après la mise à jour, les quatre demandes citent encore le reçu 155. Les deux connexions neuves reçoivent un refus d’autorisation. Les deux persistantes sont refusées pour génération obsolète, dont une sans retour dans les délais. Trois retours TCP et aucune exécution s’ajoutent donc au dénominateur. Les quatre opérations de la séquence 92 réussissent. Les 3 456 opérations témoins réussissent. Le verdict de continuité depuis la décision reste défavorable.

Le [recalcul](lag21.py) lit les deux exports publics. Le mode privé vérifie aussi l’empreinte des captures, les signatures de l’agent et l’absence de dérive des données publiées. Les instants de la projection sont relatifs à la borne haute de la carte du reçu 156. Les colonnes de lecture restent vides quand les valeurs du bail n’ont pas été renouvelées.

```sh
python3 -I -B lag21.py
python3 -I -B lag21.py --run "$DOSSIER_PRIVE/trg32-pilot-c-21-run"
```
