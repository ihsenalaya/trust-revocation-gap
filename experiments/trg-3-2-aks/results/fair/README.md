# Adaptive88F · effet du décalage initial des contrôles Medium

Les deux reprises à **120 GET/min** regroupent les deux stimuli de la série E concernés par le changement de calendrier. Ils étaient connus avant le réglage de F. Comparaison exploratoire, sans substitution aux six [blocs E](../advance/README.md). Les résultats de contrôle historiques, y compris les détections plus rapides, restent inchangés.

| Délai moyen restreint Medium, secondes | HG | E | F |
|---|---:|---:|---:|
| h07 | 1,002–1,299 | 5,148–5,452 | 3,509–3,795 |
| h09 | 3,742–4,045 | 2,976–3,274 | 3,363–3,667 |

Chaque cellule résume quatre retraits. Les intervalles bornent la mesure temporelle. La régression de h07 est atténuée et reste présente vis-à-vis de HG. L’avantage de E sur h09 diminue. À cinq secondes, Medium sur h07 passe de 1/4 confirmations certaines à 3/4. Sur h09, F donne 2/4 certaines et 2/4 indécidables à cette borne. Les quatre y étaient observables à dix secondes.

Pour F, 24/24 retraits sont détectés en dix secondes et aucun dépassement de 9 s n’est observé parmi 136 intervalles High, 92 Medium et 80 Low. Les bornes de détection High s’améliorent sur h07 et se recouvrent légèrement sur h09. Les intervalles de détection Low se recouvrent sur h07 et diminuent sur h09. La dernière prise en charge initiale intervient après 5,13 s. Un compromis subsiste donc au démarrage.

Le [CSV des six contrastes](paired.csv) indique 142 GET source par bras contre 140 et 137 pour E. Sur les traces complètes, le pic de F est de 120 en 60 s et de 143 en 72 s sur les deux bras. Les appels Kubernetes passent de 696 à 710 et de 685 à 706. Ces coûts et les deux blocs ne permettent pas d’établir une supériorité générale de F. Les deux archives par bras sont conformes.

Le [lecteur](../../adaptive/fair/paired.py) reconstitue les lignes depuis les quatre synthèses privées vérifiées et le registre HG. Le [correctif](../../adaptive/fair/README.md) échelonne les départs Medium indépendamment de la date des retraits. La répartition change au démarrage. Aucun réglage à 180 GET/min n’a été modifié.
