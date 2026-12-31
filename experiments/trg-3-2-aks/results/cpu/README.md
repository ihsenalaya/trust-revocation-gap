# P3 sur AKS, deux vagues de 80 cibles avec un worker

Le contrôleur exécute le même binaire avec une configuration Go différente. [Construction](../../p3/cpu/) et [comparaison](comparison.csv). Chacune des deux reprises et chacune des deux variantes CPU atteint 80/80 confirmations API et 80/80 canaux appliqués avant 60 s. Les contrôles de stabilité passent. Ces quatre mesures restent hors des 88 essais.

| Vague | CPU du processus (s) | RSS (Mio) | Convergence (s) | Confirmées à 10 s | Conflits 409 initiaux |
|---|---:|---:|---:|---:|---:|
| p3-01-80-1 | 2,99 → 1,35 | 54,1 → 93,1 | 53,530 → 57,710 | 14 → 12 | 26 → 43 |
| p3-02-80-1 | 3,00 → 1,34 | 52,3 → 80,6 | 51,530 → 56,075 | 15 → 12 | 18 → 34 |

La baisse observée des secondes CPU dépasse 54 % dans les deux cas. Elle s’accompagne d’une augmentation de la mémoire, de l’attente médiane en file et du temps de convergence. La marge de la première vague tombe à 2,290 s. Conserver cette variante en évaluation. Deux comparaisons successives ne permettent ni d’isoler l’effet de chaque réglage, ni de garantir ce résultat à une autre concurrence.

Depuis la racine de l’expérience, exécuter `python3 -I -B results/cpu/compare.py`. Les fichiers rank et times donnent la projection par vague et les 80 horodatages par vague. Le SHA-256 du résultat relie chaque ligne aux preuves privées. Les deux copies ont été relues avant retrait des charges.
