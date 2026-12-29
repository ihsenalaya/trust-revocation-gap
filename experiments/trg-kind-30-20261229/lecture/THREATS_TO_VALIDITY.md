# Menaces à la validité · avant collecte 3.0

Les chiffres proviennent du diagnostic de la référence 76c0161. Une action proposée reste à valider sur la cible autorisée.

| Domaine | Preuve et portée | Gravité | Conclusion en cause | Correction proposée | Critère de réduction | Limite résiduelle |
|---|---|---|---|---|---|---|
| Interne | 2 UID miroir différents | Critique | Toute attribution 3.0 sur la cible conservée | Comparer les inventaires sous verrou et exiger une cible admissible | Identités et propriété entièrement vérifiées | Une identité constante ne garantit pas une machine inchangée |
| Construction | PUT unique dans 4/50 essais principaux de reprise | Forte | RQ2, durée après persistance | Apparier requête, réponse, UID et version, GET encadrants | Intervalles compatibles et décision attribuable | L'instant interne du stockage reste borné |
| Construction | 12 fins globales censurées parmi 90 | Forte | RQ2, fin Linux | Fenêtre uniforme, suivi cgroup et remplaçants, activité indépendante | Tous les flux couvrent 120 s ou censure explicite | Retour au-delà de la fenêtre possible |
| Causalité | 2 218 succès après création, aucune première expiration attribuée | Forte | RQ3, application | Dater dépôt, révisions et réalisation avec une variante d'observation | Identité exclusive et cinq rejets liés, contrôle et récupération, intervalle plus étroit | Une borne de preuve peut rester tardive |
| Instrumentation | Deux relevés requis, un décodage perdu | Forte | RQ3, délai et sélection | Cadences randomisées, archivage avant décodage | Surcoût mesuré par bloc et erreurs isolées | Effet de la sonde toujours possible |
| Confusion | Grâce et PID 1 changent ensemble, τ et stratégie également | Forte | RQ2 et RQ4, effet propre | Plan croisé et comparaison à budget imposé | Ordres équilibrés, un facteur à la fois, coût vérifié | Les variantes changent le domaine d'inférence |
| Statistique | 15 ou 60 tests P3 donnent des verdicts différents | Forte | RQ5, concurrence | Familles et horizons gelés, sensibilités publiées | Estimations et correction sur toutes les familles prévues | Précision limitée des petits blocs |
| Sélection | 320 inconnues initiales et 129/156 suivis stricts | Forte | RQ5, convergence | Première tentative, bornes extrêmes, reprises à part | Conclusion conservée sous bornes et suivi complet | Incidents potentiellement informatifs |
| Sélection | GHSA 253 puis 155 paires | Forte | RQ1, calendriers | Population commune et nouvelle cohorte horodatée | Publier manquants, périodes et écarts signés | Cadre de sélection par base et mois |
| Construction | Horodatage publié, certificat ou date modifiée | Forte | RQ1, propagation | Vérifier les champs, séparer disponibilité et métadonnées | Provenance documentée champ par champ | Aucune première visibilité historique inférable |
| Dépendance | 6 000 occurrences de 80 digests, 12 événements par bras | Forte | RQ4 et RQ5 | Rééchantillonner le bloc ou la paire entière | Une seule contribution indépendante par unité d'assignation | Corrélation sérielle et hôte commun |
| Reproductibilité | Plusieurs versions, 2.5 complet mais fermeture refusée | Forte | Toutes | Rejeu vierge, SHA, journal préfixe, sorties non nulles documentées | Reproduction byte à byte des sorties déterministes et refus des anomalies | Le matériel et les secrets restent privés |
| Externe | Couche BusyBox partagée | Forte | RQ2–5, diversité | Applications et comportements distincts épinglés | Sommaire de chaque application et cycle de vie observé | Panel de convenance |
| Production | Deux workers sur un seul poste WSL | Critique | Extrapolation à un parc distribué | Réplication sur hôtes indépendants autorisés | Mesures par hôte et réseau physique distincts | Pas de généralisation automatique |

