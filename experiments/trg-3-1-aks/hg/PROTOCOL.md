# HG · Suite P5, ordonnanceur corrigé

Cette variante de la famille historique_31 sur AKS reprend les [stimuli et conditions P5 de H31](../h31/PROTOCOL.md) ainsi que la [répartition des lots HD](../hd/PROTOCOL.md). Les règles de décision, les priorités, le calendrier des changements, les τ et les budgets de chaque rang restent inchangés. Le seul changement de traitement est [l'origine de la prochaine échéance](../multitrust/fleet/queue.go) après succès du contrôle natif. Un départ en retard n'autorise aucun rattrapage multiple. Un échec conserve la temporisation de reprise.

## Démarrage

Les quatre premières paires déjà documentées restent rattachées à leurs binaires. Avant d'ouvrir le rang 5, il faut avoir rejoué la paire de contrôle [HF](../hf/PROTOCOL.md) complète depuis ses deux copies. En cas de dépassement résiduel, conserver le nombre de lectures liées, les écarts et une analyse de leurs causes. Aucune valeur de τ n'est augmentée. Le contrôle utilise le premier stimulus et ne rapporte aucun crédit. Sa configuration Flux est l'origine technique du passage à HG. Le dernier reçu scientifique précédent est celui du rang 4, sans compter HF dans sa filiation.

Les 56 paires prévues, soit 112 bras, sont celles de la référence aux rangs 5 à 60, dans [l'ordre figé](images.json). Les échéances pour High, Medium et Low de la stratégie Adaptive sont respectivement de 4,5, 6 et 9 s à 120 GET/min, puis de 3, 4 et 6 s à 180 GET/min. PeriodicUniform conserve 6 et 4 s. Les intervalles entre lectures corroborées sont aussi comparés strictement au τ de la stratégie, qui est son maximum configuré. Les GET sur 72 s, les incréments et les appels Kubernetes de la vie du processus ont chacun leur dénominateur.

## Preuves et conclusion

Chaque lot comporte trois paires au plus, la dernière tranche pouvant en contenir moins. Seule une paire entièrement vérifiée est publiable. Garder les incidents en privé sur les deux comptes. Un résultat scientifique défavorable est terminal. Les strates de code sont distinctes dans l'analyse. Le nombre d'identifiants source couverts est cumulable puisque le plan n'en contient aucun deux fois. Une seule paire ne démontre ni supériorité, ni équivalence de coût.

Le lanceur reprend le workflow d'arrêt et le compte Automation déjà présents. Le garde conserve l'identité, les bornes, le contrôle d'inactivité à quinze minutes et le droit de lecture limité aux seuls reçus de progression de la tranche. Aucun calcul ne doit attendre le rejeu hors cluster. L'arrêt est demandé dès la fin des acquisitions utiles. Conserver la version du garde et l'échéance UTC du lancement pour le lecteur indépendant. La collecte et sa vérification restent deux opérations distinctes.
