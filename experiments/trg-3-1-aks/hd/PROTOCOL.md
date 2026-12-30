# HD · poursuite de P5 par lots bornés

Cette tranche relève uniquement de la famille historique_31 sur le cluster AKS privé. Elle ne contient aucune acquisition kind, aucune qualification P5 et aucune mesure AP203. Elle conserve le protocole de [H31](../h31/PROTOCOL.md), les paramètres de [HC](../hc/PROTOCOL.md) et le traitement AKS-3.1-multi. L'objectif est la couverture des 60 paires de la source.

## Filiation et sélection

Le premier lot admis doit commencer au rang 5 et être relié au rang 4 acquis, scellé sur les deux comptes et rejoué. Les rangs 1 à 4 restent dans leurs propres dossiers et toute reprise sur les mêmes emplacements est interdite. [images.json](images.json) liste les 19 lots, 56 paires et leurs 112 bras, dans l'ordre extrait des lignes de référence. Les effectifs prévus par version source sont respectivement 36, 12 et 64 pour 1.0, 1.1 et 2.2-kind dans cette tranche. Les configurations uniformes et adaptatives conservent leurs τ historiques de 6 et 9 s à 120 GET/min, 4 et 6 s à 180 GET/min. L'enregistrement de la ligne, les douze instants de révocation, la chauffe et la rotation des stratégies sont vérifiés dans la construction ACR dd25. Ce contrôle n'ouvre aucune mesure.

## Exécution

Chaque session sélectionne au plus 15 paires consécutives du plan, par lots de trois paires au maximum. Départs aux rangs 5, 20, 35, 50. Une seule mesure à la fois. Chaque rang utilise son propre répertoire, sa source signée et ses ATA dédiées. Horloge vérifiée sur 481 lectures à 250 ms, puis pendant la paire, seuil de 5 ms. Fenêtre de 72 s par bras, état de confiance initial et preuves indépendants, contrôle des deux copies par rang. Les tranches n'utilisent ni le budget des comparaisons supplémentaires ni des résultats hors campagne. Le budget de requêtes est nominal. L'équivalence du coût n'est jugée qu'à l'échelle complète de chaque budget.

Le même opérateur dd22 et la même image de mesure dd23 restent épinglés. Tous les chemins sont préconstruits dans dd25. Le contrôleur Azure passe aux deux chemins du lot suivant puis au lecteur après conformité. Le seul identifiant de reprise variable est le SHA-256 du résultat vérifié du rang précédent. Les mises à jour se limitent aux trois configurations Flux dédiées, sans purge ni forçage, avec vérification avant et après. Le GET de référence ne renvoie pas d'ETag. Lorsque cet en-tête est absent, la double lecture et le contrôle de l'identité, de la spécification et de la dernière modification ne rendent pas le PATCH atomique. Un unique écrivain est indispensable.

Le contrôleur de coût indépendant vérifie l'AKS chaque minute. Le délai maximal est de 15 minutes sans progression, 116 minutes après disponibilité et 128 minutes depuis le début prévu, fermeture anticipée sur erreur ou fin de travail. Le droit conditionnel de suivi des reçus sur la première copie reste en lecture seule et se limite aux noms exacts de la session, sans liste. Le contrôleur principal exige les deux copies. Les signaux de vie seuls ne renouvellent aucun bail.

## Observation et reprise

Consulter `./hd/status.ps1 -From 5` pour la première session. Après scellement, `./hd/receipt.ps1 -First 5 -Previous <sha256>` recoupe les reçus du premier lot. `./hd/review.ps1 -Action Read -First 5` lit le rejeu privé une fois ce dernier lancé dans Azure. Conserver les acquisitions incomplètes, les éventuels conflits, les censures et les résultats négatifs. Aucun test non observé ne peut être comptabilisé. L'arrêt technique se traite à partir du premier emplacement réellement libre. Une tentative ouverte ou une rupture d'empreinte interdit la reprise directe. Le dernier résultat portant une double preuve et le verdict indépendant doivent être consultés avant tout changement de session.
