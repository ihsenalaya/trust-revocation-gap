# Installation du lecteur P5

L'avenant ne modifie aucune mesure du [contrat HF](PROTOCOL.md). Les cibles Adaptive et PeriodicUniform et le binaire du collecteur sont inchangés. Le [lot de déploiement](release.json) distingue les deux ressources de test et le lecteur. Le nouveau gabarit donne un nom distinct au Pod du lecteur et à son répertoire sur le disque durable. Le conteneur utilise toujours le binaire épinglé, le même répertoire logique par expérience, les deux comptes et le même ordre de retraits.

L'API Flux remplace le dictionnaire de substitutions lors d'une mise à jour. [Le lanceur](resume.py) compare le contenu complet avant et après l'opération. Il rétablit simultanément les neuf valeurs attendues en les dérivant de la configuration autorisée. Les valeurs d'accès restent dans le laboratoire. Une clé SSH non vide interdit cette transition OCI. Les états `null` et chaîne vide de ce seul champ signalent l'absence de clé.

Seule une nouvelle configuration conforme à l'inventaire exact peut être mise en œuvre. Le lecteur antérieur ne peut plus débuter une mesure dès que son temps restant devient inférieur à 600 s. Un marqueur d'ouverture déjà présent bloque tout nouveau départ. Le mécanisme de sécurité externe est indépendant du poste et de la tâche de mesure. Chaque nouvelle session exige une preuve d'arrêt de la précédente, une relecture des deux copies et une surveillance active avec sa propre échéance.

Après la collecte, utiliser `./hf/review.ps1 -Action Run -Until <limite-UTC-originale>` une seule fois sous le rôle de relecture, puis `./hf/review.ps1 -Action Read`. Le code présent dans le dépôt est borné aux ressources et dates de la campagne. Il ne faut pas relancer une ancienne acquisition pour produire une relecture.
