# AP202 · Avenant instrumental du pilote A-P2 sur AKS

Le 30 décembre 2026. Reprise technique de `ap201` avec `retry_of=ap201`. Unité toujours unique `trg31-pilot-A-P2`. [Protocole parent](../ap201/PROTOCOL.md) · [Interruption](../runs/ap201-20261230/diagnostic.json). Les 96 échanges de calibration d'AP201 restent exclus. Aucune réécriture, aucune mesure principale à prolonger.

## Condition initiale et chronologie

Une preuve signée peut donner plusieurs calculs TRG avant la lecture d'un nouvel état. La génération Go est le rang du calcul dans le processus. Elle ne sert pas à compter les publications de la source. Conserver intégralement les générations, marqueurs et bornes dans l'ordre. Chacune des trois publications doit posséder un seul groupe de calculs consécutifs sur la même version non vide du même ATA, même workload, même backend et même digest, même état, après la publication et avant la fin du GET ATA qui atteste la transition. Une seconde version, un objet différent, un rang manquant ou un ordre indémontrable interdisent de conclure. La relecture signée vérifie Ed25519 dans Azure. La publication suivante suit la constatation de l'état attendu. Les trois groupes sont TRUSTED, REVOKED, TRUSTED. Aucun mécanisme de sélection d'une trace favorable.

T0 est toujours le tout premier marqueur de décision de retrait. Compter aussi les recalculs et leurs écarts, sans déplacer les origines. La création de la règle n'est pas instrumentée directement par le bras A. La sensibilité temporelle l'encadre au plus tôt à la décision et au début du dernier GET négatif, au plus tard au retour du premier GET positif. Ne pas assimiler cette lecture au changement du noyau.

## Périmètre et effets

Le code applicatif du contrôleur historique et la règle ne changent pas. Le nommage des objets, la source locale et le montage changent de périmètre vers `trg31-ap202`, `ar-*` et un chemin de preuves neuf. L'identité de service du collecteur garde sa portée existante dans son espace et reçoit le même rôle limité aux objets d'essai du nouvel espace. Aucune suppression et aucune modification des objets antérieurs. Les deux ouvertures et les deux résultats AP201 doivent conserver leur empreinte et confirmer l'arrêt avant acquisition.

Toutes les bornes, la qualification, les huit flux, les 320 créneaux initiaux, les 80 de récupération, le délai de réponse de 180 ms, le suivi après décision et la fenêtre stricte de 15 s restent ceux du parent. Les quatre flux de récupération de la cible commencent sur sockets neuves. Aucun rétablissement manuel du port 8080. Le retour des seuls journaux est autorisé après les observations. Les réponses et expirations mesurent la disponibilité TCP. Les instants T1 et T2 et le mécanisme de filtrage restent non attribuables dans ce bras.

## Exécution bornée

Deux images du registre privé et un job Azure Automation à usage unique, avec garde d'arrêt externe. Le rejeu des deux copies et des signatures est obligatoire. Une anomalie technique conserve son propre reçu. Un échec scientifique valide reste terminal et empêche le contraste apparié. Les résultats P5 éventuels sont indépendants.
