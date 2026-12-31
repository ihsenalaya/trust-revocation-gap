# Éligibilité des pilotes Blue-Green

Deux lectures concordantes des UID et des démarrages ont retrouvé les deux nœuds attendus le 31 décembre 2026 à 16 h 51 UTC. Aucun ne satisfait le sélecteur de la cible jetable. Le [relevé](workers.json) et la [décision](review.json) donnent 0 nœud admissible sur 2 et un code 2. Le seul changement depuis le [contrôle de 14 h 19](../verification1419/README.md) porte sur l'instant du relevé et son empreinte. Seuls les nœuds et l'identité du cluster ont été interrogés à nouveau. L'état des métadonnées et les observations réseau antérieures conservent leurs dates initiales.

Les [admissions à blanc et contrôles précédents](../README.md) laissent ouvertes les questions des accès à l'hôte, à l'identité cloud et aux destinations externes. Le déploiement historique exige une cible jetable autorisée isolée de ces accès et des autres charges. Aucune cible de ce type n'est disponible sur l'AKS admis. Une étiquette ajoutée aux nœuds partagés ne suffirait pas.

Les deux pilotes restent NOT_RUN. Aucun accès résiduel, taux d'erreur ni délai de bascule n'a été mesuré. Aucune image historique n'a été lancée.

Rejeu depuis le dossier parent avec la même référence 3.1 que lors du contrôle précédent.

```sh
rc=0
python3 -I -B decision.py --workers recheck19/workers.json --aks-root "$AKS31" > /tmp/selection-trg-1651.json || rc=$?
test "$rc" = 2 && cmp /tmp/selection-trg-1651.json recheck19/review.json
```
