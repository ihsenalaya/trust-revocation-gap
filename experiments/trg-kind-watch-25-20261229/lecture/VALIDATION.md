# Validation de TRG 2.5-kind

## Origine et intégrité

Le [lot parent](reference/controle-trg-kind-cilium-24.zip) conserve ses 129 empreintes, ses 424 tests et son verdict de couverture au code 2. La chaîne de vérification part de son archive complète, contrôle son manifeste et applique les diffs des [deux phases](CONTRATS.md). La phase d’acquisition référence le journal et les preuves de validation instrumentale. Seules les preuves de la nouvelle phase d’acquisition peuvent occuper les créneaux P2.

Le [reçu initial](checks/protected-before.json) et le [reçu final](checks/protected-after.json) comparent les octets au périmètre historique. Ce contrôle porte sur 3 952 entrées du dépôt de travail, 2 409 de décembre, 1 823 de la publication initiale, 19 de sauvegarde et 3 d’archives. Le [diff Git](checks/diff-protege.json) contrôle séparément le dépôt de travail, l’index et les entrées non suivies. La publication utilise une copie distincte.

## Conditions expérimentales

La cible est le cluster kind d’origine, un contrôle et deux workers du même hôte WSL2. Docker Desktop 4.103.0.249122, Engine 29.10.2, kind 0.31.0, Kubernetes 1.35.0 et Cilium/Hubble 1.20.6. Aucun changement de réseau, du mécanisme de révocation ou de quarantaine. Le contrôle des [identités avant instrumentation](checks/identite-160832.json) puis [avant acquisition](checks/identite-161913.json) couvre les trois conteneurs, volumes et agents, les images, le contexte dédié, les UID et les adresses. Deux adresses diffèrent de la sauvegarde réalisée avant le changement historique de Docker. Les adresses utilisées concordent entre Docker, Kubernetes, CiliumNode et agents.

- D01 au code 2 conserve la lacune du témoin HTTP initial malgré deux fois huit surveillances positives.
- D02 au code 0 confirme deux fois huit surveillances avec trafic réel, les changements de politique observés et la persistance du dernier segment. Une interruption de client est refusée, les sept autres flux restent conformes. Les onze altérations hors ligne sont rejetées. Voir le [reçu](export/d02/resume.json) et les [observations](export/d02/observations.json).
- La vérification TRG active et distincte utilise une vraie révocation et une politique agissante. Le [contrôle](export/instrument/control.json) vérifie la chaîne d’attribution et la récupération des quatre flux. Le [rejeu](export/instrument/synthese/attempts.csv) donne un résultat instrumental unique, exclu des deux pilotes et des 40 unités.
- Les [horloges du contrôle](export/instrument/sessions.json) et [de l’acquisition](export/acquisition/sessions.json) conservent les relevés. La décision sur les 481 triplets est recalculée indépendamment du code de sortie de chaque lanceur. La borne stricte de couverture des surveillances est indépendante de la tolérance d’horloge de 5 ms.

## Suites logicielles

| Suite | Résultat et périmètre |
|---|---|
| Référence publique 2.4 | 424 réussites sur 424 dans une extraction distincte |
| [Tests publics](analyse/tests_publics.py) sur l’acquisition 2.5 | 163 réussites sur 163, dont 24 de liaison native et d’horloge, 42 d’admission, 14 de surveillance, 29 de liaison publique, 30 de flux, 6 du diagnostic, 8 des sauvegardes et 10 de l’incident de lecture des journaux |
| [Tests privés](checks/tests-prives.json) | 105 réussites sur 105 pour chacune des deux couches, avec les mêmes familles de 13, 22, 14, 13 et 43 tests |

Les suites se recouvrent. Aucun total cumulé n’est calculé. Les [régressions de surveillance](analyse/test_watch25.py) comprennent les déficits exacts de 9,353215 et 3,070573 ms, les quatre positions du signal, la reprise de version, la perte d’événement, l’expiration, les erreurs, le blocage de tâche et l’échec de persistance. Les données de test restent hors des mesures.

## Vérification des observations

Sous les verrous privés, le lecteur natif vérifie les signatures, les liens entre les enregistrements et les verdicts ainsi que la continuité des journaux. Les sauvegardes sont relues par manifeste, avec contrôle du préfixe et de la stabilité des pièces précédentes. Le [registre](export/acquisition/journal.json) publie les empreintes des fichiers par tentative. Les [points de sauvegarde](export/acquisition/points.json) rattachent les tranches au journal. La projection indépendante reconstitue les [verdicts](export/acquisition/synthese/attempts.csv), les [appariements](export/acquisition/synthese/links.csv) et les [surveillances](export/acquisition/veilles.csv).

Le [bilan de complétude](bilan/completion.json) sépare l’acquisition et la fermeture. Le contrôle d’exhaustivité rejette les divergences de plan, d’identité, de phase, de chronologie, de reçu ou de rapport. Le [mode de rejeu](REJEU.md) restitue le code réel depuis une extraction vierge. Une conclusion de causalité indirecte porte sur la chaîne instrumentée. Hubble ne fournit pas directement l’UID de règle.

## Résultat de la vérification privée

L’instrument et la première puis la seconde session d’acquisition ont rendu respectivement 0, 1 et 0 selon leurs reçus natifs. L’erreur de la première session vient de la lecture des journaux de l’essai 27 après une admission d’horloge réussie. La tentative A000029 reste invalide et A000030 la référence comme prédécesseur. Le [reçu](checks/incident-27.json) et les [17 empreintes et bornes](checks/incident-27-index.json) conservent la distinction. Pour la seconde session, l’enveloppe externe de terminal a signalé 1 malgré le code 0 du lanceur WSL, confirmé par le fichier de sortie et le reçu natif. L’origine de cet écart de l’enveloppe reste inconnue. Les [codes](checks/codes.json) sont séparés. Les contrôles suivants ont été exécutés indépendamment après libération des verrous.

Le rejeu privé sous verrou et le recalcul public d’acquisition rendent 0. Le registre contient 43 tentatives, 42 verdicts avec 336 surveillances validées et une invalidité technique. Les 40 emplacements initiaux de P2 sont complets. Le lecteur public et le privé concordent sur 42 verdicts et sur l’exclusion de l’incident. Les 12 points de sauvegarde sont liés au journal final. Ils couvrent les pilotes, les dix blocs et un point supplémentaire après la reprise de l’essai 27.

## Fermeture suspendue

Le [contrôle final d’identité](checks/cible-finale.json) retrouve les trois conteneurs, volumes et agents attendus ainsi que le bon UID de kube-system. La sauvegarde finale des 1 043 fichiers a été relue intégralement au code 0. La vérification native sans suppression `python3 -B tools/teardown.py` renvoie 1 avec `unexpected system change`. Le [constat indépendant](checks/fermeture-refusee.json) identifie les deux objets miroirs de kube-apiserver et d’etcd, créés respectivement le 29 décembre à 13 h 09 min 48 s et 49 s UTC. Les deux portent la référence du bon nœud de contrôle et sont prêts. Cette observation ne permet pas de désigner la cause du remplacement.

L’inventaire d’origine reste inchangé. Les 14 Pods système sont actifs, 12 UID sur 14 concordent. Aucun espace de noms de test, aucune évaluation TRG et aucune tentative ouverte ne subsistent. Aucune commande de suppression du cluster n’a été lancée. Le code de couverture de ce lot reste 2. La suite exige une revue explicite de la divergence et une procédure de fermeture approuvée qui vérifie la provenance des deux objets remplacés. Aucune unité de mesure n’est à reprendre.
