# HTTP05 · qualification locale AKS du 31 décembre

Le filtre HTTP04 coupait la santé locale avec le trafic distant. La [variante HTTP05](../../neuvector/live/health/README.md) ouvre uniquement le tuple de la sonde déclarée dans le cgroup de l'application de test, sans étendre le bail réseau. La vérification a porté sur deux Pods éphémères, un par nœud du laboratoire, sans montage de l’hôte. Le même objet BPF est intégré aux images de qualification et HTTP. Le [verrou](HTTP05.lock.json) a pour empreinte `852b1557f175791cad162e9bdae027ac087b522593999ea3a1e5d439f12e7c62`.

| Vérification dans le cgroup courant | [Nœud A](../../kernel/trg32-leaf-a-05.json) | [Nœud B](../../kernel/trg32-leaf-b-05.json) |
|---|---|---|
| Deux liens créés, entrée et sortie | oui | oui |
| Connexion TCP locale sans permission refusée | oui | oui |
| Écho local autorisé reçu | oui | oui |
| Autre port source local refusé | oui | oui |
| Ancienne session locale refusée après péremption de la permission | oui | oui |

Chaque contrôle négatif exige une erreur de refus ou d’expiration et une augmentation du compteur de rejets. L'opération positive exige une réponse exacte. Chaque exécution est sortie à zéro et les deux copies de chaque reçu privé concordent. Les compteurs agrégés ne permettent pas d'attribuer chaque paquet. Aucun scénario HTTP distant ni comparaison NeuVector n'entre dans ce tableau. La durée maximale propre à la sonde est 180 ms. La [recette](README.md) permet de rétablir les contrôles des lecteurs. Les liens de cette variante sont privés au processus et ne demandent aucune épingle persistante. Cela ne certifie pas le retrait des épingles du pilote intégré.
