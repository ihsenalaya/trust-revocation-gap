# Série avec l'agent corrigé (fix1), annoncée avant son lancement

Écrit le 1er janvier 2027 à 01:02 UTC, avant tout essai de cette variante.

La série d'origine (`../run261231`) reste la référence. Elle n'est ni refaite ni modifiée. Les deux séries ne sont jamais mélangées dans un même résultat.

## Ce qui change

| Élément | Série d'origine | Variante fix1 | Motif |
|---|---|---|---|
| Agent TRG | `sha256:eaa687bd…` | `sha256:46c9ee68…` | L'agent refusait Blue, encore de confiance, quand il lisait l'ancre et la décision pendant un renouvellement. Il relit maintenant pendant 250 ms au plus, puis refuse. Un retrait n'attend jamais. |
| Arrêt de Blue | attente de 10 s après l'arrêt de nginx (défaut d'ingress-nginx) | `--post-shutdown-grace-period=0` | Blue, déjà isolé, disparaissait vers 31 s pour une limite de 30 s. |
| Sonde persistante | une réponse tardive comptait pour la requête suivante | la réponse tardive est lue et écartée | Elle donnait de faux succès après le refus (`test_probe.py`). |

Tout le reste est identique : cluster, versions, objets eBPF, contrôleur, politiques réseau, générateur, protocole, seuils et règles de verdict.

## Essais

| Pilote | Contrôle | Série |
|---|---|---|
| Ciblage | `trg32ing-tg20` | `trg32ing-tg21`, `trg32ing-tg22`, `trg32ing-tg23` |
| Bascule | `trg32ing-sw20` | `trg32ing-sw21`, `trg32ing-sw22`, `trg32ing-sw23` |

Règles :

- la série démarre si les deux essais de contrôle vont jusqu'à la collecte avec l'agent corrigé, quels que soient leurs verdicts ;
- tous les essais sont publiés ; aucun n'est remplacé ni écarté ;
- aucun essai n'est ajouté d'après les résultats ; un ajout serait annoncé ici avec son motif.

Critère principal de la correction : nombre de coupures de Blue avant le retrait (`cuts_while_trusted`). Critère de non-régression : délais de protection et d'isolement dans les limites du protocole.

SHA-256 des scripts :

```
87df9b328941356e064e1126e467c97043834126b110efdfb8960ceaea30cee0  pilot.py
5e5341799d6b1e64f7091e4c622e9e9a732a771363591cfeaa38860b2cf664fb  probe.py
06bbd55c1500ee5a22f56866bc11494be1a1e51c083e31b8baf333838c7d90e7  policies.py
49f51de41375e1be6637ea7e582d2eee59ac66d90527791aa12ab7e10dac36d2  common.py
```

## Essai complémentaire annoncé le 1er janvier 2027 à 01:33 UTC

Dans les cinq premiers essais avec l'agent corrigé, aucune lecture n'est tombée pendant une écriture du contrôleur (`decision_rereads` = 0). L'absence de coupure ne prouve donc pas encore le correctif. À ce moment, `sw21` à `sw23` ne sont pas terminés.

`stress.py` accélère les renouvellements, sans retrait ni charge HTTPS. Deux essais de 180 s, une fois chacun, dans cet ordre, après la fin de la série : `trg32ing-st1` avec l'agent d'origine, puis `trg32ing-st2` avec l'agent corrigé.

Mesures : écritures d'ancre, coupures de Blue, cycles refusés par motif, relectures. Les deux résultats sont publiés quels qu'ils soient. Ils ne remplacent aucun essai des deux séries et ne comptent pas dans leurs verdicts.

```
40bd4117b8b704c2a9c415ccc832242ea954b8913c2f7d6c00348ca0c4346167  stress.py
```
