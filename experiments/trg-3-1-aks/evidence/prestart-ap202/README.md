# Contrôle des reçus avant le démarrage du 30 décembre 2026

Le premier job AP202 s'est arrêté sur KeyError ligne 212 avant le démarrage. Le document brut d'AP201 a exactement l'empreinte attendue sur les deux comptes. Il ne contient pas la clé baseline. La projection de diagnostic PowerShell avait converti l'absence en entier zéro. Dans le producteur AP201, cette clé n'est ajoutée qu'après la phase controller. Aucune mesure de référence n'en découle.

Les lanceurs session-b.py exigent l'absence de cette clé, les 294 événements, les six marqueurs, la phase controller et le motif initial_state, ainsi que l'empreinte initiale. La modification porte sur la vérification d'un préalable. Aucun changement de contrôleur, capteur, critère de qualification, résultat antérieur ou échéance d'arrêt. Le deuxième job réutilise le garde en cours et vérifie que le premier est arrêté sans ouverture. Aucun nouvel identifiant scientifique n'a été consommé lors du premier lancement.

Pour P5Q, utiliser submit-b.ps1 et status-b.ps1 avec les scellés initiaux. La soumission vérifie également l'insuccès du premier job de contrôle et la fin du second. Les jobs de rejeu utilisent un compte indépendant.
