# Essai local d’intégration de la réconciliation

**Résultat observé** · B et C ont réussi, avec un serveur Kubernetes 1.29.0 et un etcd locaux temporaires. [Reçu pseudonymisé](resultat.txt). Durée de la commande avec cache Go prérempli 13,505 s. Le test Go a pris 8,82 s, démarrage et arrêt inclus. Ces temps ne représentent pas des délais de révocation.

## Reproduction

Depuis la racine publique avec une copie intacte `operator` de la référence `796b068`, un cache Go local contenant les dépendances, les binaires Linux amd64 d'envtest 1.29.0 et un espace temporaire suffisant :

```sh
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local GOMAXPROCS=2 GOMEMLIMIT=750MiB
export KUBEBUILDER_ASSETS="$TMPDIR/envtest/controller-tools/envtest"
bash integration/integration.sh "$TMPDIR/operator"
```

Configurer au préalable `GOCACHE` et `TMPDIR`. Le script contrôle par SHA-256 les exécutables, les sources et la CRD. Le patch et les tests s'appliquent dans une copie temporaire. L'environnement du test est recréé avec un HOME vide, `KUBECONFIG=/dev/null` et `UseExistingCluster=false` explicitement imposé dans le test. Le client vient exclusivement du serveur envtest, les adresses de l'API et d'etcd sont vérifiées en boucle locale. Il n'y a ni contexte implicite ni installation sur une cible externe. Aucun fichier de cette expérience n'a été ajouté aux sources originales.

## Portée de la preuve

Les deux cas utilisent la vraie CRD, un Deployment à zéro, un client direct et une source HTTP locale avec signature Ed25519 vérifiée par le collecteur Go. Le test appelle successivement la fonction de réconciliation `step` du contrôleur B/C. Il relit le registre, le canal, la condition de statut `TRG31Applied`, les UID et les spécifications de NetworkPolicy. Avant la création initiale de la politique, il constate sur l'API la décision révoquée persistée en attente. L'erreur 503 est injectée une fois sur la méthode Create du client. L'écriture effective est contrôlée dès le passage suivant, avec une nouvelle instance du contrôleur utilisant le même client direct. La politique est ensuite supprimée avec préconditions UID et RV, puis réparée avec un nouvel UID sans modifier la décision. Une nouvelle preuve de confiance déclenche son retrait sans demander de réplica.

Le contrôle porte sur l'API et le stockage. Il ne couvre ni arrêt de processus du gestionnaire, ni minuterie, ni panne réelle du serveur, ni droits d'un compte de service en cluster. Aucun nœud, aucun Pod, aucun Cilium, aucun agent eBPF et aucune admission TRG ne participent au test. Aucune conclusion de coupure réseau n'en découle. Le reçu conserve seulement les lignes `LOCAL` et les résultats des tests, sans les UID éphémères.
