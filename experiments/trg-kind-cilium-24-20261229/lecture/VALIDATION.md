# Dossier de vérification · 29 décembre 2026

## Point de départ

Référence `4690c29daf84df2782d2222ed4fb64e68ce51712`. Le contrôle de son [ZIP](reference/controle-trg-kind-d6.zip) donne 574 empreintes conformes, 279 tests logiciels et le code 2 au rejeu hors ligne. Le manifeste 2.3 et ses deux tentatives restent inchangés. Le rejeu privé retrouve `failed` et `REACHABILITY_LOSS` pour la seconde tentative. La [reconstruction du schéma](historique/DIAGNOSTIC.md) distingue les quatre dépôts sans règle et les sept réalisations dont le nom de Pod manque.

Le poste utilise Docker Desktop 4.103.0.249122, Engine 29.10.2, WSL2 6.6.87.2, kind 0.31.0, Kubernetes 1.35.0 et Cilium/Hubble 1.20.6. [Inventaire](checks/identite-145211.json) et [horloges des nœuds](checks/domaine-origine.json). Les trois conteneurs et leurs trois volumes ont gardé leur identité. Deux adresses diffèrent de l’instantané précédant la mise à jour Docker. Les adresses effectives de Docker, Kubernetes et Cilium concordent. Les trois agents ont les UID attendus. Les [lectures initiales](checks/schemas-live.json) ne montrent aucune règle dans les trois dépôts. Aucun déploiement Azure, changement de CNI ou remplacement de cluster.

## Gel, acquisition et relecture

| Étape | Gel UTC | Départ UTC | Préqualification | Continuité des sondes | Sortie |
|---|---|---|---:|---:|---:|
| Instrument | 14 h 57 min 56 s | 15 h 01 min 51 s | 0,056007 ms | 0,066498 ms | 0 |
| Acquisition | 15 h 04 min 56 s | 15 h 08 min 52 s | 0,088839 ms | 0,035046 ms | 1 |

La capacité libre sur le volume physique au départ de chaque observation atteignait respectivement 6 454 et 6 288 Mio. Les fichiers [instrument](export/instrument/sessions.json) et [acquisition](export/acquisition/sessions.json) conservent les 481 mesures de chaque préqualification et la sortie de commande. Les deux admissions temporelles ont réussi. L’arrêt est le refus du pilote 04 par le garde de qualification.

- Le contrôle positif produit cinq appariements consécutifs distincts sur 151 sondes reliées. Dépôt et réalisation portent la révision 4 pour cette série. Les cinq constats en direct, les trois rapprochements négatifs entre pièces réelles et les treize mutations en mémoire ont les résultats attendus. [Liste et provenance](export/instrument/control.json). La mutation d’un UID, d'une identité, d'une révision ou d’un objet n’a pas été provoquée sur le cluster.
- Les lecteurs privé et public concordent pour chaque tentative 2.4. Le contrôle comporte 1 310 sondes et le pilote 1 295, toutes périodes confondues. Les dénominateurs de la période d’exposition sont dans les [flux du contrôle](export/instrument/synthese/flows.csv) et [flux du pilote](export/acquisition/synthese/flows.csv). Les 242 correspondances locales du pilote ne permettent aucune attribution causale, faute de continuité finale. Quatre flux rétablis sur quatre dans les deux observations.
- Le premier export public a correctement signalé une surveillance trop courte, mais s’arrêtait avant de produire le tableau du résultat défavorable. Le lecteur de présentation recalcule maintenant l’écart, exige le motif privé concordant et empêche qu’une telle observation fournisse une attribution. Les sorties du contrôle instrumental demeurent identiques. Aucun code de collecte gelé n’a été changé après observation.
- Les [journaux instrument](export/instrument/journal.json) et [acquisition](export/acquisition/journal.json) comptent chacun cinq enregistrements propres après le préfixe 2.3. Les répertoires de sauvegarde ont été contrôlés par empreintes, soit [41 fichiers](export/instrument/backup.json) et [41 fichiers](export/acquisition/backup.json). Chaque index privé comporte 24 pièces liées à la tentative. La vérification native de chaque phase sort à 0. Aucun doublon, aucune tentative en cours. Aucun reçu de retrait du cluster n’est émis.
- Le contrôle postérieur en lecture seule du [correctif](correctif/watch.patch) utilise les huit flux de ressources du laboratoire, sans nouveaux objets applicatifs. Les huit derniers segments ont commencé après le signal de fin et se terminent entre 4,012 et 4,027 s après lui. [Reçu pseudonymisé](checks/veille-direct.json). Ce contrôle ne qualifie aucun pilote.

## Exécution logicielle

Les 279 tests du lecteur D6 et 145 contrôles complémentaires sont exécutés dans la suite publique, soit 424 tests. Le groupe de 38 scénarios d’admission de cette suite reprend les 35 cas historiques de la barrière avec des données 2.4 et trois tests nouveaux. Les 24 tests publics de liaison native incluent les 22 tests gelés et deux bornes supplémentaires sur le véritable identifiant de campagne. Douze régressions supplémentaires travaillent sur des copies en mémoire des observations réelles.

Les 60 tests privés de P2 passent sur 2.3. Leur application directe à 2.4 a d’abord produit 45 erreurs de préparation. Le double du laboratoire ne connaissait pas `phase_rows` dans 34 cas, dix enregistrements manquaient de version et le reçu d’horloge manquait dans un cas. Les [adaptateurs de scénario](analyse/test_live24.py) et [d’admission](analyse/test_gate24.py) utilisent les nouvelles entrées sans réécrire les suites gelées. Le contrôle privé final comprend 13 tests unitaires, 11 d’intégration, 39 d’admission avec rejeu signé et 22 de liaison, soit 85 réussites. Les tests de la barrière isolent l’horloge et les verrous dans un environnement temporaire. Les résultats des suites publique et privée se chevauchent et ne doivent pas être additionnés. [Reçu des tests privés](checks/tests-prives.json).

La suite complémentaire teste les identités, le changement de propriétaire, l’ambiguïté des origines, le retour arrière de révision, le franchissement de la limite d’horloge, l’altération de preuves et la fin des surveillances. Les jeux de test sont éphémères. [Procédure et signification des codes](REJEU.md).

## Intégrité et portée

Les deux contrôles [avant](checks/protected-before.json) et [après](checks/protected-after.json) comparent 8 206 empreintes au même inventaire historique. Aucun fichier changé, inaccessible ou manquant dans ce périmètre. Le [diff du dépôt d’origine](checks/diff-protege.json) est vide, index compris. La livraison est constituée dans une copie Git séparée et ne contient aucune modification éditoriale.

L’export ne révèle ni adresses du laboratoire, ni clés, ni fichiers d’accès au cluster. Les noms et les identifiants sont remplacés localement. Les programmes de vérification publique contrôlent les relations projetées, les chronologies, les doubles comptes, les journaux déclarés et les empreintes des fichiers livrés. Les attestations privées de sauvegarde et de signature n’équivalent pas à un accès indépendant aux originaux.

**Couverture finale de ce lot** — 380/420, contrôles 39/39, qualifications 14/16. Le code de couverture 2 maintient la cible. Aucun test d'efficacité ni intervalle par bras n'est estimable sans observation principale.
