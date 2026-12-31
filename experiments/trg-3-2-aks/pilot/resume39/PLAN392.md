# Avenant ciblé 392

Après A391a et B391a, la cadence auxiliaire montre sur chaque nœud un dépassement client vers cible après activation mais avant réception et traitement de l'avis signé. Le flux principal est aussi exposé à cette course. Les deux résultats 391 restent publiés.

A392 puis B392, une tentative par nœud. Même traitement, mêmes flux, mêmes horaires d'offre, même limite de 180 ms à compter du début de l'opération, mêmes règles de classement et de reprise que [391](PLAN.md). Changement limité à [wait39.py](wait39.py). Sur les deux flux persistants client vers cible, lorsqu'une réponse sur la voie primaire est déjà hors délai, attendre l'avis signé au plus jusqu'à l'instant prévu du créneau + 16 ms. Ce plafond correspond à 80 % du plus petit pas de 20 ms. Les 4 ms restants sont une réserve pour l'émission. Si aucun avis n'arrive, utiliser la primaire. Ni retard programmé de l'offre, ni second envoi, ni report de l'échéance. Le délai fait partie de la latence. Conserver l'heure effective d'écriture et les écritures retardées à cheval sur la réouverture. Le noyau et la décision sont inchangés.

Le critère principal reste la continuité après activation. Le verdict dès la décision est aussi conservé, y compris si l'opération arrive avant que les règles en permettent le passage. Aucune exclusion des premières requêtes après réautorisation. La comparaison entre A391 et A392 puis B391 et B392 est descriptive, sans extrapolation.

SHA-256 de probes.py `af747cbff3fcb8c556f7d411d3a653f3ec55ac20755ffd35b6535335932494d6`. Image exécutante attendue `sha256:d176e203101c5508c2f994b492a052a03bc096535cf7130b38e087333fddcf16`.
