# Série de répétitions annoncée avant son lancement

Écrit le 31 décembre 2026 vers 23:47 UTC, pendant l'essai `trg32ing-sw01` et avant tout essai de la série.

| Pilote | Essais de la série |
|---|---|
| Ciblage | `trg32ing-tg06`, `trg32ing-tg07`, `trg32ing-tg08` |
| Bascule | `trg32ing-sw02`, `trg32ing-sw03`, `trg32ing-sw04` |

Règles :

- même cluster, mêmes images, mêmes scripts, nœuds nettoyés avant chaque essai ;
- tous les essais sont publiés, quel que soit leur verdict ; aucun n'est remplacé ni écarté ;
- aucun essai n'est ajouté à la série d'après les résultats obtenus ; un ajout éventuel serait annoncé ici avec son motif.

Les essais antérieurs à cette série (`tg01` à `tg05`, `sw01`) sont publiés à part. `tg01` à `tg04` ont servi à corriger des défauts techniques du banc.

## Modification annoncée le 31 décembre 2026 à 23:49 UTC

L'essai `trg32ing-sw01` a montré un défaut du script : la preuve du bon fonctionnement de Green, exigée avant la bascule, n'était enregistrée qu'après. La bascule n'a donc pas été tentée. Le script vérifie maintenant Green (TLS et réponses sur les huit chemins) avant de basculer. La disparition du Pod Blue est aussi mesurée en continu, au lieu d'un contrôle unique vers 31 s.

La boucle de la série initiale est arrêtée. `trg32ing-tg06`, déjà en cours avec l'ancien script, se termine et est publié hors série. Aucun résultat de la série initiale n'avait été lu à ce moment.

| Pilote | Essais de la série corrigée |
|---|---|
| Ciblage | `trg32ing-tg07`, `trg32ing-tg08`, `trg32ing-tg09` |
| Bascule | `trg32ing-sw02`, `trg32ing-sw03`, `trg32ing-sw04` |

Les règles ci-dessus restent applicables.

SHA-256 des scripts de la série corrigée :

```
ffc3243c6d3a5a95e777cdfd74439ea5eb14adde52a50302137b89c6bde01fe4  pilot.py
b7c5cb85fb3d1c528962a0d9ec847b6f948f6e4db1684ef9459228abd84c1cbd  probe.py
06bbd55c1500ee5a22f56866bc11494be1a1e51c083e31b8baf333838c7d90e7  policies.py
49f51de41375e1be6637ea7e582d2eee59ac66d90527791aa12ab7e10dac36d2  common.py
```

## Seconde modification, annoncée le 1er janvier 2027 à 00:13 UTC

La série précédente a été arrêtée : le contrôle en temps réel de la protection comptait depuis la demande de retrait et non depuis son écriture acquittée (T0 du protocole), et exigeait un refus de plus que les cinq prévus. `tg07` et `tg08` ont de ce fait demandé l'isolement total trop tôt. Ils sont publiés hors série. Essais de contrôle ensuite : `tg10` (complet) et `sw02` (arrêté avant T0 par une lecture discordante entre l'ancre et la décision, désormais relue pendant 2 s au plus).

Essai de contrôle `trg32ing-sw03`, puis, seulement s'il va jusqu'à la bascule sans incident, la série suivante :

| Pilote | Essais de la série |
|---|---|
| Ciblage | `trg32ing-tg11`, `trg32ing-tg12`, `trg32ing-tg13` |
| Bascule | `trg32ing-sw04`, `trg32ing-sw05`, `trg32ing-sw06` |

Les essais de contrôle réussis restent publiés hors série. Les règles ci-dessus restent applicables.

```
f050bc1cbac34389eb79d9c5db45e7098edbbec808ea62b5d56f1d591b1010da  pilot.py
b7c5cb85fb3d1c528962a0d9ec847b6f948f6e4db1684ef9459228abd84c1cbd  probe.py
06bbd55c1500ee5a22f56866bc11494be1a1e51c083e31b8baf333838c7d90e7  policies.py
49f51de41375e1be6637ea7e582d2eee59ac66d90527791aa12ab7e10dac36d2  common.py
```

## Troisième modification, annoncée le 1er janvier 2027 à 00:19 UTC

`trg32ing-sw03` a refusé la bascule à tort : deux observateurs ont un chemin de même nom, et leurs lignes mélangées ne couvraient plus une seconde. Ils sont maintenant évalués séparément (correction vérifiée sur les données enregistrées de `sw03`). La série annoncée n'avait pas démarré. Essai de contrôle : `trg32ing-sw07`. S'il va jusqu'à la bascule sans incident, la série annoncée plus haut (`tg11`–`tg13`, `sw04`–`sw06`) démarre.

```
0d1845a1f05738a1b2538042dcb71b53386c11aef66e4f278f43600d75366e51  pilot.py
b7c5cb85fb3d1c528962a0d9ec847b6f948f6e4db1684ef9459228abd84c1cbd  probe.py
06bbd55c1500ee5a22f56866bc11494be1a1e51c083e31b8baf333838c7d90e7  policies.py
49f51de41375e1be6637ea7e582d2eee59ac66d90527791aa12ab7e10dac36d2  common.py
```
