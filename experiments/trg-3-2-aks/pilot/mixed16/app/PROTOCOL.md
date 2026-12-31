# Contrôle applicatif sur TCP, C16 et C17

Extension prospective de C14 sur A et C15 sur B, sur le même laboratoire, les mêmes huit flux et 216 s à 250 ms, sans ajustement du délai de 180 ms. La sonde fresh16 est construite sur idle01. Les lectures serveur ne ferment pas une connexion établie pendant le premier retrait. Les deux contrôles historiques restent des tests de transport. Les témoins ne lisent pas les permissions.

## Intervention

Pour le même démarrage Linux, client et cible lisent le dernier reçu d’application de l’agent, exporté par remplacement atomique sur le nœud. Ce volume est en lecture seule dans les deux applications. Chaque émetteur joint génération, référence de décision et horodatage de début à son message. Un envoi est maintenu pour observer le sort des écritures sous retrait. La dernière génération vue n’autorise rien à elle seule. À la réception, le serveur relit le reçu, en contrôle la signature Ed25519 par OpenSSL, l’identité et les horloges. Il exige un état appliqué et autorisé, la même génération et la même décision que lors de l’émission, un bail encore valide et un âge monotone strictement inférieur à 180 ms. Une répétition de la même opération est interdite. Sous verrou, l’opération consiste en un incrément unique du compteur serveur. Le serveur journalise les états avant et après puis renvoie un écho avec le motif, y compris en cas de refus. La disponibilité TCP et l’exécution sont donc mesurées séparément.

## Dénominateurs

- Anciennes opérations différées. Écritures commencées après la borne haute du retrait temporaire et achevées avant la borne basse de la réouverture, puis reçues après la borne haute de la réouverture. Toute exécution est un échec. Les requêtes d’une génération antérieure et celles déjà trop anciennes sont également décomptées séparément, leurs ensembles pouvant se recouvrir.
- Rétablissement. Les 120 s suivant l’activation de la réouverture reprennent la fenêtre commune des deux références. Publier chaque flux, toutes les tentatives, les réponses à temps et les exécutions. Isoler les opérations éligibles arrivées avant échéance avec la génération actuelle, le permis valide et la preuve d’émission autorisée. Aucune exclusion de la mesure de bout en bout pour une lecture indisponible ou une rotation de génération.
- Témoins. Quatre flux de 864 créneaux par essai. Compter chaque erreur.
- Coût. Temps CPU des processus client, cible et témoin d’après les journaux, coût par validation sur le thread et temps écoulé, délais des réponses et différences au contrôle du même nœud. L'écart inclut le transport du reçu et l’instrumentation. Un essai par version et nœud donne un contraste descriptif.

## Limites

Le modèle suppose des sondes honnêtes sur un même noyau et la protection du montage de l’agent. La trame d’un émetteur hostile n’est pas authentifiée individuellement. La signature atteste une décision locale, sans garantir l’absence de délai de propagation entre la décision, la carte noyau et la lecture du fichier. L’intégrité du compteur est vérifiée par sa succession sans trou sur les journaux scellés. Il ne s’agit pas d’une transaction externe. Ni le succès de l’écho, ni un résultat logiciel, ni une génération absente ne sont une preuve d’exécution métier.
