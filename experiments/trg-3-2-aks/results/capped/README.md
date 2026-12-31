# Limites de lectures et fraîcheur, Adaptive88D

Le [même stimulus HG 05](h05.csv) à un worker, 180 GET/min, τ = 6 s, a été repris sur AKS avec l’image issue de la [variante D](../../adaptive/capped). Le rejeu a vérifié les deux archives privées. Sur les douze changements, quatre par classe, tous sont détectés en moins de 10 s. Le résultat de fraîcheur demeure défavorable.

| Version | High | Medium | Low | Plus long intervalle Low | GET source en 72 s |
|---|---:|---:|---:|---:|---:|
| HG | 0/98 | 0/76 | 27/52 | 6,249 s | 214 |
| [B](../low/README.md) | 0/100 | 0/76 | 0/54 | 5,880 s | 218 |
| D | 0/96 | 0/72 | 2/53 | 6,133 s | 209 |

Les fractions indiquent les intervalles strictement supérieurs à τ parmi les intervalles observés. D respecte les plafonds mesurés de 180 sur 60 s et de 216 sur 72 s, y compris les lectures de bord de trace. Les 836 GET Kubernetes comprennent 209 réponses 404 attendues du sélecteur d’injection et aucune autre erreur. Les GET source forment une métrique distincte. Le gain de fraîcheur observé avec B dépassait le coût admissible.

Un même stimulus par version ne permet aucune conclusion de supériorité. L’incertitude de la détection figure dans les bornes par classe du CSV. Rejeu privé avec le lecteur généré par `adaptive/capped/prepare.py`, digest `sha256:eda96728c74884a89a9d6af61990a8e9189b19895d9ab009b55d68b31d9dc57a`, révision `e50a4eddbabb642970aabaec78feaf4066b5696c`. Aucun essai ajouté aux 88.
