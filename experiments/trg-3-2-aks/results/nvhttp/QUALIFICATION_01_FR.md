# HTTP04 — première paire de qualification inter-nœuds

**Deux bras vérifiés, deux verdicts FAIL.** La santé locale de la cible se dégrade dans les deux bras. Les deux flux du témoin non ciblé réussissent chacun 320/320 requêtes par bras. Cette paire de qualification ne compte pas dans la série nominale.

Le client ouvre une connexion neuve par GET toutes les 250 ms. Les quatre flux réussissent chacun les 20 requêtes initiales. Le tableau distingue les 240 créneaux sous retrait des requêtes engagées avec certitude après la décision signée T0 parmi ces créneaux. La dernière colonne porte sur les 60 créneaux après le signal de réautorisation.

| Bras, dans l'ordre | Cible distante sous retrait | Cible locale sous retrait | Cible distante après T0 | Retour distant et local |
|---|---:|---:|---:|---:|
| TRG 3.2 | 6/240 | 6/240 | 3/237 | 46/60 et 46/60 |
| NeuVector | 18/240 | 18/240 | 14/236 | 16/60 et 40/60 |

Les échecs sont des expirations de connexion. Sur 320 tentatives par flux, la sonde de boucle locale vers 127.0.0.1 expire 248 fois sous TRG et 242 fois sous NeuVector. La sonde distante expire respectivement 248 et 266 fois. Les deux bras retrouvent cinq réponses distantes consécutives. La présence d'un processus ne suffit pas à garantir la réussite de la sonde locale.

| Délai en secondes | TRG 3.2 | NeuVector |
|---|---:|---:|
| Dernière réponse distante réussie depuis T0, sous retrait | +0,588 à +0,609 | +3,477 à +3,498 |
| Première expiration de la série stable depuis T0 | +1,011 à +1,032 | +3,899 à +3,920 |
| Cinquième expiration depuis T0 | +2,012 à +2,033 | +4,899 à +4,920 |
| Cinquième succès depuis la décision de réautorisation | +2,564 à +2,585 | +10,951 à +10,972 |

Ces intervalles bornent la fin des tentatives, avec arrondi extérieur à la milliseconde. L'attribution individuelle des rejets demeure **INCONCLUSIVE**. L'ordre est fixe, la paire unique et le pont NeuVector fait partie du chemin mesuré. Ces observations ne permettent de conclure ni à une supériorité ni à une cause précise du délai.

## Périmètres de coût

Les 81 relevés sur 80 s donnent le temps CPU cumulé et le pic de la somme des RSS des processus suivis. La vérification rapproche leurs identités des conteneurs. Les périmètres diffèrent.

- TRG 3.2 consomme 1,17 s CPU et atteint 55 840 768 octets de RSS dans le périmètre instrumenté. Deux processus sont suivis, le moteur de décision et l'application cible qui embarque le filtre.
- NeuVector totalise 36,62 s CPU et 1 290 457 088 octets de RSS. Le moteur de décision, quatre processus du contrôleur et huit des deux Enforcers représentent 36,58 s CPU. Le processus du pont ajoute 0,04 s. L'application cible ne figure pas dans ce total.

Ces mesures incluent l'activité de fond des processus observés. Elles ne quantifient ni le coût marginal de la révocation ni toute la consommation du cluster.

## Rejeu

Le [CSV agrégé](qualification-01.csv) et son [empreinte](qualification-01.csv.sha256) sont publics. Une cellule vide indique un champ sans mesure applicable. Le [script](export.py) appelle le [lecteur de paire](../../neuvector/live/pair.py) sur les deux archives privées relues en double, puis vérifie les comptes par flux. Les deux arguments suivent l'ordre d'exécution.

```bash
sha256sum --quiet -c qualification-01.csv.sha256
python3 -I -B export.py --aks "$aks31" "$dual_trg" "$dual_nv" --check
```

Pour une autre paire complète, `--write` crée sans écrasement les fichiers de sa phase et de son rang. Le code 0 atteste la concordance des preuves, y compris si un verdict scientifique est défavorable.
