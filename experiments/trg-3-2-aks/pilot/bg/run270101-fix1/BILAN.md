# Variante corrigée (fix1) : bilan

Ce bilan complète [celui de la série d'origine](../run261231/BILAN.md) sans le remplacer. Les deux séries ne sont pas mélangées.
Trafic bénin uniquement. Essais du 1er janvier 2027 (UTC), sur le même cluster. Délais comptés depuis T0, le retrait acquitté par le contrôleur.

## En bref

| Essais sans aucun verdict en échec | Série d'origine | Variante corrigée |
|---|---|---|
| Ciblage, série annoncée | 0 sur 3 | **3 sur 3** |
| Bascule, série annoncée | 0 sur 3 | **1 sur 3** (deux essais arrêtés par le script de pilotage) |
| Bascule, complément avec script réparé | sans objet | **3 sur 3** |
| Essais exploitables où Blue est coupé avant tout retrait | 9 sur 15 | **0 sur 10** |

Toutes les bascules effectuées avec l'agent corrigé (`sw20`, `sw22`, `sw24`, `sw25`, `sw26`) ont terminé avec 0 requête échouée sur 550.
L'attribution des refus à eBPF reste non concluante partout : elle n'est pas comptée comme un échec ici.

## Les trois corrections

| Élément | Avant | Après |
|---|---|---|
| Agent TRG | refuse Blue s'il lit pendant un renouvellement | relit pendant 250 ms au plus, puis refuse ([agent.patch](agent/agent.patch)) |
| Arrêt de Blue | 10 s d'attente après l'arrêt de nginx | `--post-shutdown-grace-period=0` |
| Sonde persistante | une réponse tardive comptait pour la requête suivante | la réponse tardive est écartée ([test_probe.py](test_probe.py)) |

L'autorisation déjà installée garde sa propre échéance pendant la relecture. Un retrait de confiance est traité dès la première lecture, sans attendre.

Le programme de l'agent d'origine a été reconstruit à l'identique depuis les sources historiques. La nouvelle image ne diffère que par ce correctif, avec les mêmes objets eBPF. Les 19 tests existants et 7 nouveaux passent sur les deux objets.

## Preuve du correctif de l'agent

Renouvellements accélérés, sans retrait ni charge, environ 197 s par agent ([stress.py](stress.py), annoncé avant lancement, preuves dans [preuves_renouvellements/](preuves_renouvellements/)).

| | Agent d'origine | Agent corrigé |
|---|---|---|
| Renouvellements de confiance | 493 | 490 |
| **Coupures de Blue encore de confiance** | **26** | **0** |
| Cycles refusés (`decision_unavailable`) | 26 sur 395 | 0 sur 393 |
| Relectures pendant une écriture | sans objet | 35 |
| Relectures abandonnées | sans objet | 0 |

## Série annoncée

### Ciblage : 3 essais sur 3 sans verdict en échec

| Essai | Refus stable du webhook Blue (limite 3 s) | Isolement HTTPS depuis T0 (limite 15 s) | dont après la demande | Blue disparu (limite 30 s) | Requêtes perdues avant T0 |
|---|---|---|---|---|---|
| `tg21` | 0,03 s | 9,09 s | 0,33 s | 21,2 s | 0 |
| `tg22` | 0,10 s | 9,21 s | 0,43 s | 21,4 s | 0 |
| `tg23` | 0,14 s | 9,08 s | 0,28 s | 22,0 s | 0 |
| `tg20` (contrôle) | 0,10 s | 9,03 s | 0,46 s | 21,1 s | 0 |

### Bascule : 1 essai sur 3 sans verdict en échec

| Essai | Bascule commandée | Première réponse de Green | Isolement HTTPS | Requêtes échouées sur 550 | Plus long intervalle sans succès (limite 1 s) | Blue disparu | Verdicts en échec |
|---|---|---|---|---|---|---|---|
| `sw21` | arrêté avant T0 | | | | | | essai non mené |
| `sw22` | 4,96 s | 5,01 s | 9,14 s | 0 | 0,29 s | 21,5 s | aucun |
| `sw23` | refusée | aucune | 5,01 s | 300 | 0,26 s | 35,0 s | HTTPS, retrait |
| `sw20` (contrôle) | 4,95 s | 5,11 s | 9,26 s | 0 | 0,28 s | 21,5 s | aucun |

`sw21` et `sw23` ont échoué sur un contrôle du script de pilotage, qui lisait la décision puis le statut pendant un renouvellement. Ils restent comptés dans la série.

## Complément de bascules, script réparé

Ajouté après avoir vu les échecs de `sw21` et `sw23`, et annoncé avant lancement. Il ne les remplace pas : à lire à côté de la série, pas à sa place.

| Essai | Bascule commandée | Première réponse de Green | Isolement HTTPS | Requêtes échouées sur 550 | Plus long intervalle sans succès | Blue disparu | Verdicts en échec |
|---|---|---|---|---|---|---|---|
| `sw24` | 4,77 s | 4,84 s | 9,24 s | 0 | 0,27 s | 21,5 s | aucun |
| `sw25` | 4,74 s | 4,87 s | 9,05 s | 0 | 0,28 s | 21,5 s | aucun |
| `sw26` | 4,89 s | 4,96 s | 9,10 s | 0 | 0,28 s | 21,2 s | aucun |

## Lecture des délais

- La suppression du Pod Blue est demandée par le scénario à T0+19 s, et l'isolement total environ 9 s après T0. Les délais depuis T0 incluent ces attentes.
- Le délai propre au mécanisme est celui du refus sélectif : moins de 0,25 s dans tous les essais exploitables de la variante.

## Limites et points non corrigés

- **Aucun témoin sans protection.** Ces pilotes ne mesurent pas la durée pendant laquelle Blue resterait accessible sans le mécanisme.
- Aucune exploitation n'est jouée : rien ici ne démontre le blocage d'une attaque.

- **Blue disparaît encore après 35 s quand l'isolement total arrive tôt sous charge** (`sw23`, et de même dans la série d'origine). Cause probable, non vérifiée : nginx attend des connexions que l'isolement a coupées, jusqu'à la limite de 15 s de Kubernetes.
- Les restes eBPF d'un essai antérieur provoquent toujours l'isolement total. Les nœuds sont nettoyés avant chaque essai.
- Le générateur de charge ne rouvre pas une connexion cassée. Il est resté inchangé pour garder la même charge.
- L'attribution des refus à eBPF reste non concluante dans tous les essais.
- Trois répétitions par pilote ne donnent pas de statistiques.

Les 88 expériences, le manuscrit, les résultats historiques et l'agent d'origine n'ont pas été modifiés. Je n'ai pas vérifié si le défaut de l'agent d'origine a touché des expériences antérieures.

## Fichiers

[SERIE.md](SERIE.md) (annonces et empreintes), [resultats.csv](resultats.csv), [preuves/](preuves/), [preuves_renouvellements/](preuves_renouvellements/).
