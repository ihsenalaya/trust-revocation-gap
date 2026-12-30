## AKS · Adaptive88 sous surcharge

Une fenêtre de 72 s par bras et par budget, avec 1 s de délai ajouté à chaque GET source. B-1 et B-4 utilisent un et quatre traitements concurrents. C-4 change le calendrier à concurrence inchangée. Les trois bras rejouent les mêmes douze retraits par budget, quatre par priorité.

- **120 GET/min**. À quatre réconciliations, Low dépasse τ sur 22/36 intervalles sous B et 0/44 sous C. Variation des GET source de C par rapport à B (High -6, Medium +0, Low +9). Dépassements observés sous C (aucun sur les intervalles fermés).
- **180 GET/min**. À quatre réconciliations, Low dépasse τ sur 30/52 intervalles sous B et 0/65 sous C. Variation des GET source de C par rapport à B (High -5, Medium +1, Low +13). Dépassements observés sous C (aucun sur les intervalles fermés).

La fraîcheur ne résume pas le délai de détection. À 180 GET/min, la médiane Low passe de [0,712 – 1,013] s avec B-4 à [3,302 – 3,600] s avec C-4. Le coût et le maximum des appels sur 60 s sont indiqués séparément.

| GET/min | Bras | Priorité | τ (s) | Intervalle max (s) | > τ / fermés | Non clos | GET source | Détectés | ≤ 10 s / après / incertains | Médiane détectés (s) |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| 120 | A88B-1 | High | 9 | 13,202232469 | 23/26 | 0 | 22 | 4/4 | 2 / 2 / 0 | [6,018 – 6,311] |
| 120 | A88B-1 | Medium | 9 | 12,845345572 | 22/28 | 0 | 24 | 4/4 | 4 / 0 / 0 | [4,637 – 4,926] |
| 120 | A88B-1 | Low | 9 | 12,845555813 | 24/25 | 0 | 22 | 4/4 | 2 / 1 / 1 | [7,427 – 7,715] |
| 120 | A88B-4 | High | 9 | 8,504182011 | 0/65 | 0 | 62 | 4/4 | 4 / 0 / 0 | [2,737 – 3,030] |
| 120 | A88B-4 | Medium | 9 | 7,566038203 | 0/50 | 0 | 47 | 4/4 | 4 / 0 / 0 | [3,725 – 4,019] |
| 120 | A88B-4 | Low | 9 | 9,504289516 | 22/36 | 0 | 32 | 4/4 | 4 / 0 / 0 | [5,055 – 5,353] |
| 120 | A88C-4 | High | 9 | 6,503793388 | 0/60 | 0 | 56 | 4/4 | 4 / 0 / 0 | [3,187 – 3,479] |
| 120 | A88C-4 | Medium | 9 | 8,004248618 | 0/50 | 0 | 47 | 4/4 | 4 / 0 / 0 | [1,481 – 1,777] |
| 120 | A88C-4 | Low | 9 | 8,003647994 | 0/44 | 0 | 41 | 4/4 | 4 / 0 / 0 | [1,498 – 1,794] |
| 180 | A88B-1 | High | 6 | 12,815034473 | 24/24 | 0 | 21 | 4/4 | 4 / 0 / 0 | [9,074 – 9,369] |
| 180 | A88B-1 | Medium | 6 | 13,097082306 | 25/27 | 0 | 23 | 4/4 | 2 / 1 / 1 | [7,835 – 8,125] |
| 180 | A88B-1 | Low | 6 | 12,861070170 | 25/28 | 0 | 24 | 4/4 | 3 / 1 / 0 | [6,026 – 6,318] |
| 180 | A88B-4 | High | 6 | 5,005346520 | 0/93 | 0 | 90 | 4/4 | 4 / 0 / 0 | [1,268 – 1,557] |
| 180 | A88B-4 | Medium | 6 | 5,490802440 | 0/71 | 0 | 68 | 4/4 | 4 / 0 / 0 | [2,231 – 2,523] |
| 180 | A88B-4 | Low | 6 | 6,191534095 | 30/52 | 0 | 49 | 4/4 | 4 / 0 / 0 | [0,712 – 1,013] |
| 180 | A88C-4 | High | 6 | 4,671275274 | 0/88 | 0 | 85 | 4/4 | 4 / 0 / 0 | [1,131 – 1,430] |
| 180 | A88C-4 | Medium | 6 | 5,671716719 | 0/72 | 0 | 69 | 4/4 | 4 / 0 / 0 | [3,060 – 3,355] |
| 180 | A88C-4 | Low | 6 | 5,672150559 | 0/65 | 0 | 62 | 4/4 | 4 / 0 / 0 | [3,302 – 3,600] |

Le maximum du tableau concerne l’espacement des lectures. Les [72 délais individuels et leurs maxima par groupe de quatre](maxima.csv) sont bornés séparément. Avec C-4, le maximum de détection est inférieur à celui de B-4 pour les trois classes à 120 GET/min et supérieur pour les trois classes à 180 GET/min, même en tenant compte des bornes temporelles. Ces écarts concernent uniquement ces exécutions. Recalcul privé par `python3 -I -B maxima.py B120.json C120.json B180.json C180.json` sur les sorties des lecteurs review.py. Les bornes médianes représentent l’incertitude de mesure parmi les détections. Les retraits non détectés restent censurés.

| GET/min | Bras | GET source 72 s | Pic sur 60 s | Entre relevés / incréments | API GET / appels | 404 attendues / autres erreurs | CPU (s) | RSS début → fin (Mio) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 120 | A88B-1 | 68 | 65 | 68 / 67 | 268 / 335 | 67 / 0 | 0,170 | 34,88 → 36,88 |
| 120 | A88B-4 | 141 | 118 | 141 / 138 | 555 / 694 | 139 / 0 | 0,340 | 35,62 → 38,00 |
| 120 | A88C-4 | 144 | 120 | 144 / 143 | 572 / 714 | 143 / 0 | 0,360 | 35,12 → 38,25 |
| 180 | A88B-1 | 68 | 69 | 68 / 67 | 268 / 335 | 67 / 0 | 0,160 | 35,12 → 36,83 |
| 180 | A88B-4 | 207 | 176 | 207 / 205 | 820 / 1024 | 205 / 0 | 0,470 | 35,38 → 38,32 |
| 180 | A88C-4 | 216 | 180 | 216 / 216 | 864 / 1077 | 216 / 0 | 0,500 | 35,25 → 38,25 |

Les compteurs et les GET peuvent franchir des bornes différentes. Les 404 attendues concernent le sélecteur de panne. Le CPU mesure le processus et la RSS deux instantanés. Les bras B et C ont été exécutés séparément. Un unique passage par condition ne démontre ni équivalence des coûts, ni supériorité générale, ni absence de famine. Ces contrôles restent hors des 88 essais AKS et des 420 essais historiques kind.

Sources vérifiées en amont, avec leurs tableaux d’intervalles associés [B s120](../saturation/s120.csv) [intervalles](../saturation/s120-gaps.csv) · [B s180](../saturation/s180.csv) [intervalles](../saturation/s180-gaps.csv) · [C s120](./s120.csv) [intervalles](./s120-gaps.csv) · [C s180](./s180.csv) [intervalles](./s180-gaps.csv).
