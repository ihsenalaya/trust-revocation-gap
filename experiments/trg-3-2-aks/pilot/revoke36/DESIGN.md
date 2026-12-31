# Délai de retrait du droit en cours

Base f9fe69199df77a45a77866fc3d52f519025e70f4. Extension distincte de [revoke35](../revoke35/DESIGN.md). Tests ciblés sur AKS, hors des séries précédentes.

## Question

Le cycle précédant le premier GET du journal avait duré 31,04 ms sur A et 28,26 ms sur B. Peut-on réduire le délai décision → premier retrait conservatoire vérifié du droit courant en lançant les trois lectures d'identité en même temps que celle du journal, sans perte de contrôle ni de disponibilité des témoins ?

## Conditions fixées avant les mesures

Quatre blocs appariés successifs, deux par nœud pour inverser l'ordre dans les deux sens sur chacun. Huit exécutions. [Ordre et images](order.csv) fixés. Une seule exécution à la fois avec journal, cible et identités propres. Nouveau témoin dans chaque bloc afin de comparer à charge et sur le même démarrage de nœud. Aucune réutilisation des deux gardes exploratoires. Les écarts appariés sont calculés dans le sens concurrent moins série, puis présentés individuellement et par médiane descriptive. Les mesures d'un même nœud ne sont pas indépendantes.

- serial reprend l'image de fermeture conservatoire précédente. La sélection du Pod, les lectures du ReplicaSet, du Deployment puis du journal sont successives.
- concurrent demande ces quatre objets en parallèle sur réveil signé. Le nom du ReplicaSet précédemment validé permet seulement de construire le chemin de lecture. Chaque objet est relu. Les UID, le propriétaire, le Pod unique vivant, le nœud, le runtime et l'image doivent concorder. Seul un retrait authentifié peut emprunter ce chemin. Toute décision favorable exige une lecture séquentielle neuve. La première lecture est à usage unique, y compris en cas de reprise. Le traitement périodique demeure disponible et est identifié s'il devance la notification.
- Les deux bras conservent les deux groupes de lectures du canal et de l'ancre après fermeture, la vérification du journal final et la relecture du Pod et de la carte. Le contrôleur intégré reste sha256:4f399a574a416b45b7d596506387aeab8fe1b0d20f5dce4628591bb0b04c810c. Même mode watch, phase 0, avance de 125 ms, mêmes sondes et même objet eBPF. La stratégie d'enforcement, les droits et la NetworkPolicy ne changent pas.

Le critère principal est le temps entre la décision et la borne haute de la fermeture conservatoire relue dans la carte sur chaque nœud. Rapporter séparément l'activation finale, les départs après décision et après fermeture, les réceptions, les réponses, les deux directions et les témoins. Séparer les comptages stricts et ceux avec marge de 5 ms. Le contrat antérieur reste applicable à la confirmation finale. Les quatre flux ciblés et les quatre témoins primaires émettent chacun 28 opérations à 250 ms, délai de 180 ms. La sonde secondaire, deux sessions ciblées et une témoin, émet 350 opérations par session à 20 ms. Cinq expirations pour confirmer un refus stable, objectif de début stable strictement inférieur à 200 ms. L'attribution exclusive reste indéterminée si la politique concurrente peut expliquer les pertes ou si les compteurs nécessaires manquent.

Une incohérence de publication après la garde est conservée et signalée, avec ses temps et l'issue finale. Les écarts appariés restent vides si les cycles de relecture diffèrent à cause de cette incohérence. Aucun remplacement d'une observation défavorable. Seule une tentative techniquement inexploitable peut justifier le suffixe b lié par retry_of, après conservation des traces et diagnostic. Pas d'extension selon les résultats.
