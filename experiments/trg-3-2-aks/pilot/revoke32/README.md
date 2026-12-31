# TRG 3.2 — délai de révocation sur AKS

Le 31 décembre 2026, quatre retraits signés ont été exécutés sur deux nœuds du laboratoire. Sur les deux retraits avec notification, les deux compteurs de refus du noyau ont augmenté avant 127 ms. L'ensemble des quatre flux TCP ciblés commence sa séquence d'échecs avant 125 ms. Les sondes permettent de le confirmer rétrospectivement après environ 1,30 s.

**Périmètre.** Une seule comparaison appariée par nœud. Ce test isole le chemin entre la décision signée et les paquets. Le producteur dédié signe un stimulus contrôlé et deux décisions successives. Il ne refait ni la détection par le moteur de confiance, ni le déploiement complet de C21, ni une réautorisation. Les 88 essais AKS et les séries antérieures sont inchangés.

## Résultats

Chaque valeur temporelle est en ms depuis la décision locale de retrait T0, sur la même horloge monotone. Les valeurs de T2 sont des bornes hautes incluant la relecture.

| Nœud et ordre réel | Lecture initiale | T1 | T2 | Rejets noyau dans les deux sens observés au plus tard | T3 | Début stable T4 | Confirmation | Succès après T0 | Témoins |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A01 périodique | 648,87 | 672,23 | 672,48 | 874,36 | 1 053,42 | 873,19 | 2 053,96 | 12/60 | 112/112 |
| A02 notification | 8,41 | 22,98 | 23,23 | 122,12 | 301,64 | 121,65 | 1 301,86 | 0/60 | 112/112 |
| B01 notification | 9,01 | 23,42 | 23,69 | 126,92 | 304,55 | 124,76 | 1 304,98 | 0/60 | 112/112 |
| B02 périodique | 647,33 | 664,41 | 664,66 | 874,70 | 1 052,69 | 872,41 | 2 053,08 | 12/60 | 112/112 |

[Mesures par tentative](runs.csv) · [Différences notification moins périodique](paired.csv) · [Traces publiques](evidence/)

Les deux références dépassent l'objectif de 200 ms. Le gain sur T2 est de 649,25 ms sur A et 640,97 ms sur B. La dernière réponse réussie de la cible après la décision arrive à +624,29 et +623,87 ms dans les références. Avec la notification, les dernières réponses précèdent T0 de 127,50 et 124,59 ms. Dans les deux configurations, aucune réception côté destination n'a été vue pour les tentatives commencées après T2 et la marge de 5 ms (0/96 et 0/120). Les échanges ciblés antérieurs à T0 réussissent dans les quatre essais, soit 208/208. Les témoins réussissent 448/448 échanges au total. Les quatre tentatives sont exploitables, avec deux dépassements conservés.

## Cause et correction

Le [journal historique C21, ligne 281](../reauth21/audit/lag21.csv) et ses [repères temporels](../reauth21/audit/C21/timing.json) plaçaient le début de la relecture environ 620 ms après le dernier retrait. La lecture périodique est calée sur la fraction de seconde 650 ms. Un retrait publié juste après le début de la seconde attend normalement le prochain créneau. Dans les quatre essais, le temps entre T1 et la relecture de la carte reste inférieur à 0,3 ms. Cette dernière mesure concerne le chemin ciblé.

[watch.go](watch.go) surveille uniquement le journal nommé avec la connexion TLS du client Kubernetes. Il contrôle notamment namespace, nom, UID, métadonnées, signature et génération. Un retrait authentifié réveille le lecteur. Une notification ne produit aucune autorisation. [stage.py](stage.py) ajoute ce réveil à la boucle de l'agent 3.2 en appelant la réconciliation existante sur le même thread logique. Le cycle régulier reste actif, y compris si le watch est refusé ou interrompu. Il faut donner au compte de l'agent le verbe watch limité par resourceNames au journal désigné, en plus de get. Le rôle expérimental figure dans [run.sh](run.sh).

[exercise.go](exercise.go) utilise le même lecteur de notifications, la vérification Ed25519, deux lectures du journal, la validation de la liaison au conteneur et à son cgroup, la transition et le remplacement atomique de la carte. [publish.go](publish.go) utilise un compte distinct et une écriture Kubernetes conditionnée par resourceVersion. Le producteur et l'agent ont chacun leur Pod. Le statut opérationnel du stimulus est fixé pour cette expérience ciblée. Le journal dédié et l'identité de son éditeur tiennent lieu de source d'autorisation du banc. Le contrôleur complet, le traitement de ses autres ancres et la boucle de production complète ne sont pas chronométrés ici. L'agent complet modifié a été compilé et testé séparément. Aucun remplacement du déploiement partagé.

## Lecture des mesures

- T0 encadre l'affectation de la date de décision avant signature et PUT. Le calcul du délai retient sa borne basse. L'acquittement du PUT et la notification sont distincts. La notification validée arrive à +8,40 ms et +9,00 ms.
- T1 marque le retour de la seconde lecture de l'agent. T2 encadre la mise à jour et la relecture conforme de la carte. Les compteurs ingress et egress indépendants par sens sont échantillonnés par l'agent environ toutes les 4 ms. Les temps de premier rejet vu sont des bornes hautes. Les compteurs agrègent les paquets, sans attribution paquet par paquet à un identifiant applicatif.
- T3 est la première expiration TCP constatée. T4 est le plus tardif des débuts de séries stables sur les quatre flux ciblés. Il faut cinq pertes consécutives par flux couvrant au moins une seconde, sans réception distante et sans réponse tardive dans la capture. Une expiration de connexion neuve ou une expiration après écriture effective sur connexion persistante sont distinguées. T4 est donc daté rétrospectivement, avant de connaître T3. **Aucune confirmation par expiration TCP en moins de 200 ms** dans ces données.
- Trois Pods indépendants par essai assurent cible, client et témoin. Les huit flux combinent client vers cible, cible vers témoin, client vers témoin et témoin vers client avec connexions neuves et persistantes. Chaque flux comporte 28 tentatives espacées de 250 ms, sans nouvelle tentative cachée, délai 180 ms, marge d'analyse 5 ms. Quatre essais donnent 896 tentatives. Chaque Pod a terminé sans redémarrage. Les trois sondes vérifient le boot et les espaces de temps. Aucun calcul entre horloges monotones de nœuds différents.
- L'ordre a été inversé entre A et B. Le signal est programmé à la seconde UTC avec départ des sondes 3,125 s avant, de sorte que la première occasion d'observer un refus est environ 125 ms après T0. La cadence de 250 ms quantifie les délais observables. Le déphasage fixe est favorable à une forte différence avec la lecture périodique. Il n'est pas représentatif de tous les instants de retrait. Les différences de latence API varient également entre essais. Ni percentile de population, ni garantie de 200 ms sous charge, ni tolérance à une interruption du watch ne sont établis par deux paires.
- Le retrait reste actif jusqu'à la fin des observations. Aucune conclusion sur une livraison TCP différée après réouverture ou sur un renouvellement n'est possible ici.

## Vérification et provenance

Les quatre Pods agents ont chargé les mêmes deux programmes sur les seuls cgroups de test. L'agent vérifie programme, type d'attache et cgroup. Les quatre journaux et les quatre producteurs sont distincts. Les huit signatures de décision et les huit signatures de stimulus ont été relues localement avec [audit.py](audit.py). Les empreintes des archives privées sont dans les quatre JSON. [export.py](export.py) vérifie que le rejeu privé et le rejeu expurgé concordent et remplace les ports éphémères par des numéros locaux. Le rejeu public recalcule les mesures TCP et rapproche les compteurs. Il ne peut pas authentifier les identités Kubernetes ou les signatures privées dont les champs sensibles sont exclus.

Depuis ce répertoire, sans accès au laboratoire, avec Python 3.10 ou plus récent et des fins de ligne LF

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB replay.py
python3 -IB test_replay.py
```

Source parente `0ca4e5e71a34271bfdd14d5c20877274b2617c3e`. Pour reconstruire dans des répertoires neufs avec les modules Go épinglés disponibles, utiliser le contexte agent de [reauth21/build_roles.py](../reauth21/build_roles.py), Go 1.27.5 et Clang 15 pour bpfel.

```sh
bash ../reauth23/inflight/build.sh "$CONTEXTE_C21/agent" "$SORTIE1"
bash ../reauth23/inflight/bounded/build.sh "$SORTIE1" "$SORTIE2"
CLANG=clang-15 bash build.sh "$SORTIE2/agent/agent32" "$SORTIE3"
```

Les deux compilations locales du module projeté ont donné à l'octet près les mêmes exécutables et entrées d'image.

| Objet | SHA-256 |
|---|---|
| Agent complet | 1b1f059de78d1e79cd5784b7424c713615ca703fcf7dfdbc1dedfa1601404235 |
| Exécutable de mesure | a0ee66c3a751b41eb6a8996cade5f3f0e655f8ffb6d0e1d5e943e14a497393b9 |
| ELF du filtre | abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c |
| Image AKS contrôlée sur 20 conteneurs | b617e274c0cf935f13edabcd3112d9017e0287cb97e00038b619eaddfc36df69 |

Le script [run.sh](run.sh) prend un identifiant inédit de forme trg32-rv-aNN ou trg32-rv-bNN, le mode periodic ou watch, le nœud, son boot, l'UID de kube-system et l'image privée par digest. Il produit une archive tar privée en base64. Ne pas publier cette archive. Les archives privées se vérifient avec `python3 -IB audit.py "$DOSSIER_PRIVE"/trg32-rv-*` après extraction dans des répertoires portant chaque identifiant et conservation du tar original sous log.tar. Pour la fermeture, refs.txt contient une ligne par objet issue des inventaires trg31-controls.json et trg31-system.json, champs ns, kind, name et uid séparés par des espaces. [close.sh](close.sh) revérifie ces références avant retrait.

Les douze objets Kubernetes temporaires de chaque exécution ont été retirés et l'absence des objets étiquetés a été contrôlée, dernière confirmation à 20 h 31 min 31 s UTC. Les huit fermetures de descripteurs de lien ont réussi. Aucun objet n'a été épinglé par ce test. Les huit contrôles par identifiant de lien ont renvoyé `absent=false`. Le code ne conserve pas le détail de l'erreur de cette seconde vérification, donc l'absence finale des liens au niveau noyau reste non certifiée. Aucune modification des objets historiques ou système.
