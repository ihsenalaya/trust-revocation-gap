# Continuité après réouverture — validation 39

Parent Git `70b0b2548a25a1584168ac5d0bed0d309a213246`. Deux essais AKS ciblés, A391 puis B391, un par nœud du pool après reprise. Une seule révocation et une seule réautorisation par essai. Les [mesures 383](../regrant38/results.csv) servent de référence descriptive. Aucun entraînement sur les résultats, aucune estimation de puissance, aucune modification du dénominateur historique. Seul un échec technique donne lieu à une reprise, sur le même nœud, avec une nouvelle lettre et un lien à la tentative précédente.

## Hypothèse et intervention

L'activation d'un permis ne libère pas les données en attente dans une connexion TCP ordonnée. Les deux flux persistants client vers cible conservent leur socket d'origine et testent une seconde socket au créneau 1, avant le retrait. Une fois la nouvelle génération appliquée, relue et consignée, une notification signée commande le routage des nouvelles opérations sur la réserve. Le client revient sur la primaire après disparition des réponses en attente et observation des trois compteurs de file à zéro. Un lecteur continu par socket collecte les réponses, y compris les réponses tardives. Ni rejeu ni reconnexion. La notification n'autorise aucun paquet. Les règles réseau, l'agent, les sondes vers le témoin et le sens cible vers témoin restent soumis aux contrôles de 383.

## Critères

- Critère principal par nœud et cadence, toutes les tentatives ciblées commencées après la borne haute de réactivation de la carte reçoivent leur réponse en moins de 180 ms, sans marge. Rapporter également toutes les tentatives dès la décision. Les fenêtres se chevauchent.
- Vérifier les deux sessions réelles par flux, les séquences et les lectures serveur, le service de la réserve, le retour de la primaire après vidage et les délais de chaque opération. Une réponse ancienne ne valide jamais une nouvelle opération.
- Conserver le seuil de 200 ms décision vers carte et la continuité dès la décision comme objectifs distincts. Aucune réception pendant le refus confirmé. Conserver les lectures différées après réouverture. Aucune inférence d'exécution métier à partir d'un écho.
- Reprendre les 40 créneaux par flux à 250 ms, les 500 créneaux auxiliaires à 20 ms, 180 ms par opération, une fenêtre de 10 s et 600 ms de lecture terminale. Le retrait est programmé à 3,125 s et le retour à 5,225 s. Utiliser uniquement les horodatages réalisés du même démarrage Linux pour les écarts. Conserver les compteurs sans marge et avec la marge historique de 5 ms.
- Valider les témoins, l'absence de trou de mesure, les identités, les signatures, les générations et le détachement du cgroup. Les échecs observés restent au bilan. Une trace inexploitable n'autorise pas de verdict favorable.

Agent `sha256:b8154c77290dd40b278577e38fa06eef298982424c887a9d9bcba5f60517b570`. Contrôleur 383 inchangé `sha256:089044aefc29d64a538a10b2906bd92a5e558637206efb3c9e1eef6c61eecbf1`.
