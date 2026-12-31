# HTTP05 sur AKS, eBPF seul

**Essai inter-nœuds vérifié, hors série.** Le [CSV des quatre flux](ebpf.csv) provient de deux copies relues de la même archive, SHA-256 `ff2214a765afc65022f82c40508d30b0b1e52c853a16384e98064aa6d33f95df`. NeuVector est en observation passive. Ce bras ne compte pour aucune des huit paires. [Règles et commande de rejeu](../../pilot/localnegative/README.md).

- Sur 60 s après le signal, 5/240 requêtes distantes réussissent, dont 3/238 initiées après la décision. Le dernier succès survient entre +599 et +619 ms. Le premier des cinq échecs consécutifs apparaît entre +1,027 et +1,047 s. L'activation locale est bornée à +611,47 à +631,52 ms. Ces mesures n'établissent pas un refus stable sous une seconde.
- Entre les deux activations locales, aucun des 245 départs distants retenus ne réussit. La sonde locale de santé réussit 245/245 sur le même intervalle. Les deux flux témoins réussissent chacun 320/320 sur la totalité des 80 s.
- Sur 80 tentatives TCP depuis un autre port local, 7/7 connexions réussissent avant, 0/61 pendant et 12/12 après le blocage. Les 61 expirations coïncident avec un GET de santé réussi. Pour 60 d'entre elles les compteurs de rejet sortant augmentent entre deux relevés de la même génération. L'attribution paquet par paquet reste indéterminée.
- Dans les 15 s suivant le signal de rétablissement, la cible réussit 50/60 requêtes. Le cinquième succès depuis la décision de réautorisation est observé entre +1,797 et +1,817 s. Les dix autres tentatives restent dans le bilan.
- Sur la fenêtre fixe de 60 s, la santé passe de [11/240 avec HTTP04](../actuator/CONTRASTE_FR.md) à 240/240 ici. Un seul bras par version, avec une notification et une sonde modifiées, ne permet pas de quantifier séparément leurs effets.

## Vérification de la fin de trace

Le lecteur initial cherchait une décision postérieure à la fenêtre dans le préfixe de 80 s et s'arrêtait sur une clé manquante. Dernier échantillon à +80,004849 s, décision de génération 47 à +80,305094 s, application à +80,901091 s. [Le lecteur complémentaire](../../pilot/localnegative/tail.py) vérifie séparément la signature, l'ancre, le canal et le lien à l'agent, puis exige une égalité stricte du résultat des deux calculs avec et sans cette application postérieure. Les 161 échantillons et les quatre séries de 320 créneaux restent identiques. Aucun essai répété.
