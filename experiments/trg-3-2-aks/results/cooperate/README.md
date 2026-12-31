# Reprise TCP contrôlée après une nouvelle autorisation

**Les 106 opérations persistantes après réautorisation ont réussi dans leur créneau de 130 ms.** Deux contrôles AKS, un sur chacun des deux nœuds, ont conservé la socket initiale dans chaque sens. Les 106 opérations sur connexion neuve ont aussi réussi. Les témoins indépendants totalisent 320 succès sur 320. Les deux contrôles restent hors des 88 expériences.

| Couverture de la reprise à 130 ms | [Fresh‑1](../fresh/README.md) | [Fresh‑2](../resume2/README.md) | Fresh‑4 |
|---|---:|---:|---:|
| Persistance en entrée | 57/58 | 0/57 | 53/53 |
| Persistance en sortie | 58/58 | 57/57 | 53/53 |
| Nouvelles connexions | 116/116 | 114/114 | 106/106 |
| Témoins sur la fenêtre entière | 320/320 | 320/320 | 320/320 |

Les flux conservent 80 créneaux à 200 ms. Les dénominateurs après reprise dépendent de l’instant de levée effectivement observé. Sur les quatre sockets persistantes, la première réponse dans le premier créneau après levée arrive en 0,658 à 1,278 ms. Les contrôles se déroulent à des instants distincts, sans estimation d’une fréquence de défaut ni d’un effet indépendant de la charge.

## Mécanisme et limites

Dans Fresh‑2, la file TCP avait conservé jusqu’à 3 040 octets non envoyés. Fresh‑4 réutilise la [vérification coopérative](../../pilot/cooperate/README.md) introduite dans Fresh‑3. Une opération persistante exige une preuve valide obtenue dans le même créneau via la sonde sur connexion neuve. Elle doit finir dans les 130 ms initiaux. Le nombre d’octets soumis à TCP pendant le refus change. Cette variante demande une adaptation des deux pairs et ne résout pas la retransmission d’octets déjà acceptés par TCP chez un client ordinaire.

Les nouvelles connexions ont obtenu 0 succès sur 122 créneaux entièrement compris dans la fenêtre de blocage. Sur la connexion persistante, 126 décisions locales de ne pas écrire ont été observées dans la fenêtre du contrôle de socket. Aucune écriture complète pendant le refus, donc **aucun dénominateur permettant d’estimer une probabilité d’acceptation après livraison différée**. Les deux compteurs ont des bornes d’observation distinctes. Les refus locaux ne sont pas crédités au filtre. Les contrôles [de génération](../livegen/README.md) démontrent séparément le rejet de la génération antérieure sans expiration. Les 118 trames expirées de Fresh‑1 et l’échec de reprise de Fresh‑2 restent visibles.

## Défaut de publication rencontré pendant Fresh‑3

La restauration n’a pas abouti sur le premier nœud. Les empreintes des intentions signées et les journaux montrent que le renouvellement a remplacé l’autorisation explicite 139,405 ms après sa publication, sans GET enregistré dans cet intervalle. Le contrôleur a conservé REVOKED lors de sept reprises. La signature de l’objet non lu n’est pas récupérable. C’est une défaillance de la source de laboratoire. Cette tentative ne fournit aucune mesure de reprise TCP complète.

Le [signataire corrigé](../../pilot/grant/README.md) attend désormais un acquittement signé avant de renouveler. Les deux autorisations explicites de chaque essai sont vérifiées dans le journal. Ce changement ne prolonge ni bail ni échéance TCP. Les essais suivants ont une nouvelle identité. Le contrôleur reste identique.

## Pièces vérifiables

Le [tableau](summary.csv) se recalcule avec `python3 -I -B compare.py`. Les [reçus du nœud 0](worker0.json) et [du nœud 1](worker1.json) proviennent de deux relectures concordantes par archive. Ils indiquent les empreintes des images et des manifestes. Le [rejeu complet](../../pilot/grant/replay.py) nécessite les événements privés. Le diagnostic de publication s’appuie sur les empreintes suivantes.

- Archive Fresh‑3 `d85c64a1e0d0ea5eb56e3ce82cd0a77c61421029a61b1ada7bfdbf498fc0934a`
- Manifeste `e715886c30698091c005992ed377eed566f3867bf015a131cbb7c8a002bd8092`
- Sortie du conducteur `3c2942cca9c1ba4e2981a0d42ea4f6b0a2e4ecb1d603d278716ae5772ffc9424`

Sur chaque nœud, la cible attache le filtre à son propre cgroup et une politique réseau coexiste. Le [pilote hôte intégré](../integrated05/README.md) est une mesure différente. L’attribution exclusive au noyau, la validité sur tout client TCP et un comportement sans faute sur d’autres charges restent indéterminés.
