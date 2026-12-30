# Adaptive88 sur AKS · essais complémentaires de P5

Les trois bras comparent le binaire HG déjà utilisé avec PeriodicUniform (U) et Adaptive (HG), puis le binaire modifié avec Adaptive (A88). Ils utilisent le même collecteur, les mêmes douze digests et douze preuves retirées aux mêmes offsets pour un budget donné. Chaque bras dispose de sa propre clé Ed25519, de douze nouvelles évaluations, d’une source et d’un processus opérateur neufs. Les charges inertes déjà présentes en HC sont conservées. Les douze bras restent hors du dénominateur historique. Leurs noms d’objets du type `p5-r45-…` répondent à la contrainte de nommage du contrôleur HC. Les identifiants de mesure sont les identifiants `a88-…`.

## Conditions enregistrées dans layout.py

|Bloc|Budget en GET/min|Trace et décalage initial|Ordre|Rangs nominaux des objets|
|---|---:|---|---|---|
|n120|120|p5v3-120-29, 762 ms|U, HG, A88|45 et 46|
|n180|180|p5v3-180-06, 1 614 ms|A88, U, HG|47 et 48|
|s120|120|p5v3-120-29, 762 ms|HG, A88, U|54 et 55|
|s180|180|p5v3-180-06, 1 614 ms|U, A88, HG|57 et 58|

La source signée attend 1 seconde supplémentaire par GET démarré dans la fenêtre nominale des blocs s120 et s180. Le délai s’applique après ouverture de l’enregistrement de la requête et avant lecture de la preuve. Les POST de retrait restent indépendants. Cette intervention teste la contention provoquée par une source lente avec un seul réconciliateur. Elle ne sature pas intentionnellement l’API Kubernetes. Le maximum théorique de 60 lectures par minute qui en résulte est inférieur aux deux fréquences demandées. Chaque cible ne peut donc recevoir un contrôle en moins de 6 ou 9 secondes sous cette contrainte. La comparaison porte aussi sur les classes désavantagées et les intervalles non fermés.

Le délai maximal τ demeure 6 puis 4 s pour U et 9 puis 6 s pour HG et A88. Le changement de cadence interne d'A88 est détaillé dans [l’analyse logicielle](../README.md). La fréquence théorique de planification ne garantit pas une égalité du nombre de GET. Un seul triplet par condition permet une comparaison descriptive. La différence de τ entre U et les deux bras Adaptive demeure. Les ordres ne couvrent pas les six permutations et les mesures d'une même trace sont dépendantes.

## Exécution et preuves

Depuis `experiments/trg-3-1-aks`, le contexte du [Dockerfile](Dockerfile) comprend les sources `p5q/fetch.py`, `multitrust/`, `hc/extend.py`, `adaptive88/multitrust.sha256`, `adaptive88/adaptive88.patch` et `adaptive88/tests/`. L’argument de build REGISTRY désigne le registre privé autorisé. L’image hérite du pilote HG dd29 et embarque les deux exécutables identifiés par SHA-256. Le rendu demande le digest du manifeste final, le SHA de révision, le nœud du collecteur et les paramètres des comptes de stockage déjà autorisés. Le manifeste privé reste en mémoire.

`render.py` produit un seul Pod de mesure après les objets associés. Les déploiements, comptes et volumes existants ne sont pas créés ou supprimés par ce rendu. Les namespaces réservés sont `trg31-hc-u`, `trg31-hc-a` et `trg-q1`. Une exécution exclut toute acquisition concurrente. Le collecteur enregistre les 481 lectures à 250 ms, exige une amplitude au plus égale à 5 ms sur le triplet et conserve les horloges pendant les mesures. Chaque bras dure 72 s après préparation de l’état initial. Les archives sont relues à l’identique sur deux comptes avant le bras suivant. Un échec interrompt le triplet et conserve ses preuves. Un nouveau numéro de tentative ne suffit pas à lui seul pour autoriser la répétition d’un bras recevable.

Les chaînes de preuve privées ont pour racine `a88/<run>/`. Elles contiennent `opening.json`, `clock-pre.json`, `clock.json`, `result.json`, puis pour chaque bras `<attempt>/plan.json`, `<attempt>/result.json` et les fragments listés dans `parts`. Les fichiers bruts et les identités restent privés.

## Vérification

Depuis ce dossier, le contrôle du logiciel s’exécute avec `python3 -I -B test_aks.py -v`. Il vérifie la matrice, les codes montés, l’inventaire OCI, les contraintes de cadence et plusieurs refus. Il n’apporte aucune mesure sur AKS.

L’interface privée `review.verify(a,b,block,attempt,digest,revision)` attend les deux dictionnaires de fichiers binaires récupérés séparément, chemins relatifs à la racine du triplet. Elle relit les reçus et toutes les empreintes, recalcule les attributions et les coûts avec le lecteur HG épinglé, puis compare les résultats du collecteur. Le lecteur reprend la période A88 uniquement pour examiner l’échéance interne. Les dépassements restent évalués au seuil τ. La sortie complète expurgée peut être enregistrée après contrôle. La fonction PowerShell `Test-A88ReplicaPair` utilise le même lecteur. Une absence de données ou de copie donne un refus. `cleanup.script` exige le même rejeu avant d’émettre les commandes privées limitées aux objets du triplet avec préconditions UID et resourceVersion.

`python3 -I -B table.py <triplet-verifie.json> …` imprime les lignes par classe des seuls triplets complets fournis. Les colonnes finales de coût global et de provenance apparaissent uniquement dans la première ligne de chaque bras. Les cellules vides des lignes suivantes ne valent pas zéro. Les dépassements sont calculés sur les intervalles fermés entre fins de lectures corroborées. Les bords droits manquants sont comptés séparément. Les bornes de détection sont temporelles. Les deux valeurs de mémoire résidente sont des instantanés, aucune n’est un pic. Les appels Kubernetes incluent les GET du transport opérateur et les autres méthodes, tandis que le coût de la stratégie est mesuré sur la source signée. Le contrôle par métriques reste séparé des GET de la fenêtre nominale et de ceux entre les deux relevés.

