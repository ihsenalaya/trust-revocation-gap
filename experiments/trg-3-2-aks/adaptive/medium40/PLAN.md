# Adaptive88I — disponibilité de l’exécutant pour Medium

Base Git `4e9d5deef6552dd8eaf096d7f9a2360b583be141`. Le changement est limité au profil plafonné, 120 GET/min, un seul exécutant. La correction est évaluée sur deux stimuli déjà connus. C’est une comparaison exploratoire entre sessions. Les [deux bras H](../medium39/README.md) et les témoins HG, E, F et G restent inchangés.

## Hypothèse et intervention

Sur H, des tâches Low sont sélectionnées alors que leur prochaine consultation n’est pas encore permise. Les créneaux Medium échus entre-temps attendent. Après un seul GET Low réussi et une fin périodique normale, maintenir la tâche en file jusqu’à la plus tardive des deux dates suivantes, son échéance et l’autorisation du prochain GET moins un intervalle de débit Kubernetes (1/20 s). La préparation de la requête peut ainsi commencer avant son envoi. Le contrôle final du GET reste inchangé. Le calcul du délai en file conserve l’échéance d’origine. Aucun accès aux dates des retraits, aucun changement de l’ordre initial, des priorités en retard ou des reprises d’erreur.

## Mesures et critères

- Une exécution I sur h07 puis une sur h09, identifiants distincts. Aucune autre mesure simultanée. Même plan, quatre retraits par classe, 12 artefacts, 72 s, horloge préqualifiée sur 481 lectures à 250 ms, amplitude ≤ 5 ms. Aucun ajout aux 88 expériences.
- Critère principal du [parent](../medium39/PLAN.md) conservé. Pour Medium, borner la différence I moins H du délai moyen de publication à confirmation observée par l’API, restreint à 30 s. Différence strictement négative si la borne supérieure est négative. Dégradation si la borne inférieure est positive. Sinon, sens indéterminé. Contrôler aussi les écarts contre HG et G, les accès à 5 et 10 s et les deux autres priorités. Un recul à 5 s doit rester visible.
- Vérifier le mécanisme séparément par la somme et le maximum des attentes Medium, les durées des traitements Low, les délais de PUT et le nombre d’intervalles. Une file plus courte ne suffit pas à démontrer une détection plus rapide.
- High, Medium, Low gardent les périodes 5 000, 6 025 et 8 610 ms et les espacements minimaux 4 810, 6 010 et 8 600 ms après réponse. Recalculer toutes les fenêtres glissantes semi-ouvertes de 60 et 72 s, y compris les bords, avec limites de 120 et 144 GET. Vérifier les intervalles par rapport à τ = 9 s. Compter les appels Kubernetes, CPU et mémoire séparément.
- Conserver les résultats défavorables, les censures et les preuves des incidents. Reprise seulement sur invalidité technique démontrée, avec un nouvel identifiant. Vérifier les deux copies avant nettoyage limité à l’essai. Arrêter le calcul dès la fin des vérifications privées.

Binaire Go `f0445ded7ca05e7c30342b6ad9a67a78cfcb048cbb9a153cee1e6df0c3f98d5c`. Image `sha256:352dd1b885ab0399e146a8a6e134280f5a923a594d7b226c9b8ba8754df61fe9`.
