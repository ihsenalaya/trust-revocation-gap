# Prise en compte de la réduction à zéro au redémarrage

Un contrôle AKS de `p4-b01-default` par variante. Même délai de grâce de 30 s. La première tentative du nouvel instrument a été interrompue au contrôle d’horloge, avant retrait. Les deux copies ont été conservées. Le [lecteur](../../p14/fast4/fast5.py) lie l’unique reprise à cet incident et à un nouveau contrôle de synchronie. Aucun des 88 essais initiaux n’est remplacé.

| Mesure | [Fast03](../restart/observed.json) | [Fast05](observed.json) |
|---|---:|---:|
| Retrait au redémarrage | failed | pending |
| Lectures pending puis applied | 10 puis 6 | 9 puis 7 |
| PUT du canal après reprise | 2 | 1 |
| Dernier PUT depuis la décision, s | 33,018–33,034 | 32,968–32,988 |
| Nouveaux Pods et nouvelles instances Linux | 0 et 0 | 0 et 0 |
| Constance stricte pendant la reprise | INCONCLUSIVE | INCONCLUSIVE |

La [variante](../../p14/fast4/README.md) relit les générations du Deployment et du ReplicaSet. Elle observe cette fois la barrière initiale, sans erreur du premier canal. La fin de présence Linux est bornée entre 30,974 et 31,242 s depuis la décision. Le dernier PUT suit la disparition API de 459 à 831 ms. Aucun appel d’éviction n’a été nécessaire. Le retrait a convergé, avec 322 requêtes API après redémarrage. Cette observation ne démontre ni accélération reproductible ni baisse du coût total.

Le lecteur strict exige l’égalité de l’UID, de la version et des données, y compris pour le canal public. Sur les 16 instantanés, les deux lectures encadrantes du journal signé et l’ancre conservent leur UID, leur version et leurs données. Le seul écart porte sur le canal public. Son UID est invariant. Sa version et ses données diffèrent de l’état terminal sur les neuf relevés pending. Les sept relevés applied concordent avec cet état. La transition de pending à applied modifie donc ce canal. Le verdict de reprise strict reste donc inconclusif. Les deux contrôles distincts d’absence de remplacement et de vidage donnent PASS. Aucun de ces chronomètres n’est un délai de blocage réseau.

Pour vérifier depuis les deux copies privées, exécuter `python3 -I -B p14/fast4/fast5.py review --aks-root "$AKS" --prior "$FAST04" --template "$TEMPLATE" --manifest "$FAST05" --clock-proof "$PROOF" --clock-sha 4b149ac96e11944dbe80288f6e6d79cf9f980511130e4683a1d547d89c03ee1c --copies "$A" "$B"`. Chaque champ publié est une projection du JSON retourné.
