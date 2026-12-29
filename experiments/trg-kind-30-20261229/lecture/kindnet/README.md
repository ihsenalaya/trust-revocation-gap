# P1, P4 et RQ2 · Ce que les traces permettent de dater

**TRG 3.0 est en attente.** Aucun des 186 essais principaux ni des six qualifications du [plan](plan/plan.json) n’a été exécuté. La cible kindnet requise est absente. La collecte est interdite sans admission distincte. Tous les nombres ci-dessous proviennent des deux strates historiques de kind, de leurs compléments explicitement séparés ou de la série antérieure E1.

## Où se concentre le délai ?

Nous comparons, pour chaque observation, la durée entre publication et écriture de l’état révoqué à celle comprise entre cette écriture et l’effet. Le repère commun aux deux strates est l’encadrement de la transition par **GET**. L’après-état domine seulement si sa durée minimale dépasse celle de l’avant-état pour toutes les dates admissibles. Les fractions sont calculées par essai avant agrégation.

| P4 principal | Fraction médiane après état jusqu’à confirmation API | Après dominant · API | Après dominant · CRI | Avant dominant · CRI | Indécidable · CRI |
|---|---:|---:|---:|---:|---:|
| default | 89,87 à 90,64 % | 30/30 | 30 | 0 | 0 |
| grace0 | 23,34 à 29,43 % | 0/30 | 13 | 9 | 8 |
| sigterm | 30,93 à 37,04 % | 0/30 | 0 | 30 | 0 |

La confirmation API mesure l’absence stable de Pods ciblés en phase `Running`. Un objet peut subsister. Les médianes de la durée après état vont de 33,880 à 34,178 s pour `default`, de 1,232 à 1,518 s pour `grace0` et de 1,592 à 1,871 s pour `sigterm`. Le classement de dominance API demeure identique si l’on remplace le repère GET par le premier PATCH ou par la première lecture du contrôleur. Il est également inchangé en prenant la première absence API comme critère de fin. Pour les dix longs `grace0`, l’avant-état domine aussi jusqu’à la confirmation API. La part postérieure au statut ne peut être interprétée comme le coût propre de l’action. Le contrôleur la demande avant l’écriture du statut, et la cadence d’observation participe au délai.

[Une ligne par partition](resultats/partitions.csv) · [Médianes et signes par strate](resultats/dominance.csv) · [Fins globales avec les censures](resultats/global-tous.csv). Dans ces fichiers, `controller` désigne la réponse source encadrée, `decision` son intervalle jusqu’à la première demande PATCH, `get` la borne commune, `state` la meilleure borne retenue par chaque strate et `attributed` les seuls PUT reliés en 2.2. Les intervalles négatifs restent visibles lorsqu’un effet peut précéder l’état.

**Calcul.** Soient w la largeur de l’origine, E et M les intervalles de l’effet et du jalon déjà exprimés relativement à cette origine. En plaçant l’origine T dans [0,w], les supports absolus admissibles deviennent [E₋+w,E₊] et [M₋+w,M₊]. Pour chaque sommet du domaine, le calcul évalue (E−M)/(E−T) et E−2M+T. L’origine commune n’est comptée qu’une fois. L’égalité ou le chevauchement restent indécidables. Le domaine rectangulaire peut surestimer l’incertitude si d’autres dépendances temporelles existent.

La [série E1 de 30 observations](resultats/e1.json) emploie la confirmation API après une première absence de Pod Running. Le marqueur interne donne une médiane de 90,259 % mais précède la publication une fois. La première observation externe de révocation fournit une borne supérieure pour l’écriture. Sous l’hypothèse qu’elle suit la publication, la part médiane après écriture est comprise entre 88,895 et 100 %, et sa borne basse dépasse 50 % dans les 30 cas. En arrêtant le calcul à la première absence, les bornes médianes deviennent 88,490 à 100 % et les 30 cas conservent cette dominance. Ces 30 observations ne sont pas ajoutées aux essais P4.

## Décisions, conflits et lectures de statut

Les [reçus de la version 2.2](resultats/status.json) distinguent 50 essais principaux et 31 complémentaires hors pilotes. Les 81 réconciliations avec décision, PATCH et deux POST aboutissent à une réponse de statut HTTP 200. La fenêtre médiane décision → PUT est de **284,672 à 303,357 ms** sur l’horloge monotone. Les 147 lignes de transition comprennent aussi 33 réponses 409 sur 29 essais et 33 succès de reprise sans action associée. Ces 33 conflits arrivent après la réponse réussie de la première écriture. Dans 24 cas, la réconciliation qui rencontre le conflit contient des demandes d’action. La trace d’une demande ne prouve ni le succès de toutes les actions ni la cause d’un remplacement.

Le filtre temporel large trouve 246 PUT réussis, avec un seul candidat dans cinq essais. Onze essais permettent de relier une écriture au RV du premier GET révoqué, dont quatre courts principaux, six courts ciblés et un long ciblé. Pour ces onze, la largeur médiane passe de 281,729 à 19,567 ms. La [projection](preuves/d6/status.json) vérifie les couples de RV par tentative. Les pseudonymes d’UID et de réconciliation divergent entre les deux exports anciens. Leur correspondance inter-table repose sur le rejeu de cette livraison. Le candidat isolé de l’ancienne référence n’apporte pas la même preuve.

## Censures et fins Linux

| Strate P4 | Fin initiale | Fin globale | Horizon de suivi strict | Présence après API | Présence après CRI |
|---|---:|---:|---:|---:|---:|
| Référence | 45/45 | 35/45 | 20/45 | 26/45 | 11/45 |
| Reprise 2.2 | 45/45 | 43/45 | 43/45 | 27/45 | 12/45 |
| Répétitions ciblées, séparées | 30/30 | 30/30 | 30/30 | 19/30 | 9/30 |

Les 90 courts principaux ont 61 verdicts défavorables, dont les douze fins non confirmées. La confirmation globale, l’horizon et le verdict sont trois variables distinctes. En 2.2, 45/45 atteignent l’horizon initial de 1 s avant prolongation et réarmement. Pour P1 long, les dix fins globales sont confirmées. Neuf atteignent 60 s de suivi. Le long 04 reste entre 59,923182 et 59,976021 s. Sa répétition est indépendante.

Les 53 présences certaines après API comprennent 19 cas avec processus initiaux seuls, 11 avec initiaux et remplaçants, et 23 avec remplaçants seuls. Après CRI, les 23 présences proviennent toutes de remplaçants. Les temps de confirmation CRI historiques utilisent les nœuds de placement initial, les cinq flux servant au suivi. Le journal de séquences de 2.2 ne montre que des absences CRI sur le second worker des 45 courts et des 30 répétitions. La même projection détaillée manque pour la première strate. Ces preuves portent sur des processus présents dans des cgroups vérifiés. Elles ne datent ni une instruction CPU ni une réponse applicative.

Les [douze censures](resultats/suivi.csv) concernent toutes `sigterm`. Les historiques B02, B03, B05, B07, B08, B10, B11, B12, B13 et B15 ont neuf séquences trop courtes et un dernier relevé encore positif en B12. Les répétitions ne complètent aucune de ces fenêtres. Les [deux cas de reprise](resultats/cas.json) illustrent deux mécanismes différents.

* **B20.** Le remplaçant est observé sur au moins 29,658 s. La dernière lecture positive se trouve entre 35,266 et 35,286 s depuis la publication, soit 30,062 à 30,070 s après confirmation API et 30,470 à 30,518 s après confirmation CRI. Les trois derniers négatifs Linux du worker concerné couvrent au maximum 0,502 s. Les cinq états terminaux sont négatifs sans établir la stabilité. Un conflit suit la première réponse de statut, sans nouvelle demande d’action dans cette réconciliation.
* **B22.** Un autre Pod est en phase `Running` entre 5,659 et 5,670 s depuis la publication. Le couplage Linux manque pour cette instance. Quatre des cinq flux valident l’horizon, le flux API ne le valide pas. La dernière présence Linux certaine ne borne donc la fin que par le bas. Le conflit suit ici un PATCH et trois POST dans sa réconciliation. Aucun de ces appels ne prouve une exécution Linux du Pod manquant.

### Survie empirique et moyenne restreinte

![Courbes de survie opérationnelle](resultats/survie.svg)

Pour chaque essai, la fin **opérationnelle dans la fenêtre observée** est encadrée par [L,U]. En l’absence de confirmation, L est la borne basse de la dernière présence certaine et U reste ouvert, y compris si le dernier échantillon est négatif. La borne inférieure de survie à t compte les L strictement supérieurs à t. La borne supérieure compte les U strictement supérieurs à t, y compris les inconnus. L’intégrale par paliers jusqu’à 60 s est contrôlée par la moyenne de min(L,60) et de min(U,60). Le plafond analytique de 60 s ne transforme pas les suivis courts en suivis de 60 s.

| Profil P4 | Fins censurées | Moyenne restreinte à 60 s de la fin globale |
|---|---:|---:|
| default | 0/30 | 35,674 à 35,936 s |
| grace0 | 0/30 | 6,499 à 6,762 s |
| sigterm | 12/30 | 6,477 à 27,189 s |

Pour `sigterm`, les bornes par strate vont de 5,832 à 41,567 s en référence, puis de 7,122 à 12,810 s en reprise. L’enveloppe est descriptive. Elle ne constitue pas un IC. La censure est liée au profil, aux retours et aux limites des observateurs. L’indépendance conditionnelle nécessaire à une courbe de survie de population n’est pas établie. Une estimation ponctuelle de Kaplan–Meier ou de Turnbull n’est donc pas proposée. La durée jusqu’à une extinction permanente reste non identifiée pour toutes les observations au-delà du suivi. [Courbes](resultats/survie.csv) · [Temps moyens restreints](resultats/rmst.csv).

## Vérification hors ligne

Depuis ce dossier, avec Python 3.12 et un dossier de destination neuf, le calcul ne lit que les projections publiques.

~~~sh
python3 -I -B code/history30.py analyze preuves/d6 "$SORTIE"
diff -qr resultats "$SORTIE"
python3 -I -B tests/test_kindnet30.py
~~~

La commande `project` de ce même programme reconstruit `preuves/d6` à partir de la racine de la livraison kind d6 corrigée et d’une destination neuve. Elle vérifie la jointure des verdicts des 100 principaux et leurs 600 paires de bornes, hors pilotes. Les sources sont identifiées par [leurs empreintes](preuves/d6/entrees.json) et celles de [la table de statut](preuves/d6/status.json). L’audit porte sur les exports vérifiables. Il ne recrée pas des observations manquantes à partir des résumés.

[Plan et règles avant acquisition](AVENANT.md) · [Instrumentation et limites d’intégration](INSTRUMENTATION.md).
