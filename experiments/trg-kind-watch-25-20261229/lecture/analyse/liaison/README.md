# P2 · Liaison du paquet à l’endpoint et à la règle

Le calcul exige la version 2.5-kind à la fois sur la tentative et dans son origine. Aucune tentative historique des versions 2.2, 2.3 ou 2.4 ne fournit de mesure au décompte courant.

## Interface

Dans l’espace d’alias propre à la tentative, le producteur appelle `projeter.projeter(alias, samples, meta, active, ids, events=attempt["events"], before=data.get("before"))` après la projection des paquets. Le paramètre active désigne la politique intégrale, ou vaut None pour le contrôle. Le résultat occupe `attempt["liaison"]`. Chaque paquet reçoit deux indications supplémentaires, l’identité Cilium de la source et la présence explicite de l’identifiant d’endpoint de destination. Les adresses des nœuds, les attachements CNI et les versions d’objet ont chacun un espace d’alias distinct. Aucune valeur de règle n’est ajoutée à un paquet qui n’en portait pas.

L’export renseigne `attempt["realizations"]` par `verifier.realiser(attempt)`, puis met à jour les compteurs d’observations. Pour la quarantaine, le dénominateur est le nombre total de mesures, y compris les lectures interrompues. Pour le témoin sans politique, les compteurs de réalisation de règle valent zéro. Les échantillons de liaison restent présents dans les deux cas. Le témoin exige une liste de politiques vide, un dépôt explicitement vide, des révisions égales et strictement positives et le mode `policy-enabled=none`. Cilium peut sérialiser le dépôt vide par `[]` ou `null`. L’absence du champ de dépôt invalide l’échantillon. Le contrôle n’utilise aucune règle L4 lorsque la politique est désactivée. Un identifiant de destination nul ne fournit aucune preuve de transmission.

`verifier.verifier(attempt)` contrôle les réalisations et les liens aux paquets à partir des champs publiés. Il vérifie les populations puis renvoie les observations dans leur ordre d’origine. Un échantillon inexploitable garde sa place. Une pièce manquante ou contradictoire empêche d’utiliser le résultat. Le vérificateur de flux reçoit cet objet intact et appelle les deux fonctions suivantes.

- `encadrer(event, attempt, verified)` donne la méthode, les bornes, les révisions, les deux indices et l’UID de la politique établie, ou aucune attribution.
- `transmission(event, attempt, verified)` vérifie un transfert témoin sans règle. `pair` donne l’indice gauche et les deux observations pour le relevé de preuve.

## Conditions d’attribution

L’observation relie chaque CEP à son propriétaire Pod, à son réseau et au nœud. Les conteneurs doivent être prêts, sans redémarrage, et identiques à ceux de l’inventaire initial. L’endpoint de la cible doit être prêt. Son identifiant local, son identité numérique et son attachement CNI doivent correspondre à ceux du CEP. L’absence du nom du pod dans l’endpoint est admissible uniquement avec cette chaîne complète. Tout nom explicite contradictoire invalide le lien.

Le contrôle compare la politique active à l’inventaire et vérifie séparément la provenance des deux entrées du dépôt. Le sujet et les étiquettes doivent désigner le même espace de noms, la cible sélectionnée et le même UID de NetworkPolicy. Une entrée par direction est requise. Après contrôle d’origine, les deux corps doivent être identiques à l’exception de la direction. Le contrôle vérifie la révision, le refus par défaut dans les deux sens et l’exception d’entrée réservée à l’hôte local. Une autre origine compatible laisse l’attribution indéterminée.

Deux mesures **adjacentes** doivent encadrer le paquet. La première se termine au moins 5 ms avant lui et la seconde commence au moins 5 ms après. Du début de la première à la fin de la seconde, la durée maximale est 20 s. Une mesure manquante ou rejetée ne peut pas être sautée. Le contrôle conserve notamment les versions des deux pods et des deux CEP. Une mise à jour de statut peut donc suffire à rendre une paire inutilisable, même si les noms demeurent identiques. La destination du paquet doit fournir son identifiant local. Les deux identités Cilium sont exigées, sans exiger d’identifiant local de la source sur un trajet inter-nœuds.

L’attribution directe exige aussi cet encadrement. L’attribution indépendante repose sur les deux observations et laisse vide l’UID absent du paquet d’origine. La chronologie du contrôleur, la continuité des surveillances, l’absence de réutilisation d’un paquet, les sondes HTTP et le rétablissement sont contrôlés séparément. La projection conserve les égalités vérifiables entre alias. L’authentification des pièces intégrales dépend des originaux scellés.

## Tests hors ligne

Depuis la racine de la copie de travail, exécuter `python3 -I -B analyse/liaison/test_liaison.py`. Les cas construits en mémoire ne produisent aucune observation expérimentale.
