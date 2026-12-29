# Capacité après révocation · Plan minimal prospectif

**État.** Aucun déploiement, aucune mesure post-révocation de service. Les 27 lignes du [plan](plan.json) sont en attente d’admission et d’intégration. Les tests locaux vérifient l’instrument. Les anciennes commandes sleep et shell ne sont pas des serveurs. L’application HTTP est une nouvelle charge avec les mêmes facteurs expérimentaux, sans équivalence de durée présumée.

## Plan fixé avant acquisition

Trois qualifications isolées emploient le gestionnaire TERM et 30 s de grâce. Elles couvrent une requête courte sur connexion neuve, deux requêtes successives ou plus sur la même connexion avec traitement de 1 s, et un calcul distinct dans un descendant. Les qualifications ne s’ajoutent pas aux estimations. Une connexion perdue n’est jamais reprise sous le même identifiant.

Le seul mode court est retenu pour les comparaisons. Six blocs appariés croisent les deux durées demandées et deux traitements de TERM sur le même binaire. Les six permutations des trois profils de référence apparaissent une fois. Le quatrième profil est inséré dans chaque bloc. La graine 20261229 et l’alternance des deux workers sont fixées dans [probe.py](probe.py). Chaque cellule comporte deux répliques, une preuve signée et une révocation contrôlée. Un bloc, et non une requête, est l’unité d’inférence.

| Traitement | Grâce | PID 1 |
|---|---:|---|
| default | 30 s | disposition par défaut |
| grace0 | 0 s | disposition par défaut |
| sigterm | 30 s | gestionnaire de fin du traitement en vol |
| trap0 | 0 s | même gestionnaire |

Vérifier que le serveur est réellement PID 1 et que le gestionnaire choisi est celui de la cellule. Le témoin local n’est pas PID 1 dans un conteneur. Comparer les effets simples à commande fixe et à grâce fixe, puis la différence des différences. Les six blocs donnent un minimum bilatéral de 0,03125 par test des signes en l’absence de pertes. Après correction de Holm sur trois contrastes, aucun rejet à 5 % n’est possible. Cette vérification minimale est descriptive et peut établir un contre-exemple individuel documenté. Elle ne donne pas une estimation précise de sa fréquence.

## Chaîne de mesure exigée

1. Activer uniquement avec identité, verrou, quota, restauration et stockage validés. Reprendre le protocole 3.0 des cinq flux sur une nouvelle copie qualifiée. Épingler le nouveau manifeste et ses digests dans les deux workers, le Deployment, l’observateur et le sujet de preuve. Le binaire issu de [service.c](service.c) attend le mode 1, 2 ou 3 et le comportement default ou drain. Injecter uniquement POD_UID par la Downward API, sans jeton ni privilèges, sans exposition externe. Le programme de production TRG reste inchangé.
2. Le gestionnaire doit fournir un client isolé, des sockets vers les seuls Pods de la cellule et une sonde témoin indépendante validant le chemin. Observer les deux UID initiaux puis chaque nouvel UID à partir de la première adresse vérifiée, y compris si la suppression a déjà commencé. Conserver les échecs de connexion, les changements d’adresse et les fenêtres sans route. Une tentative impossible faute de liaison reste inconnue. Ne pas faire dépendre la sonde de la sélection Ready d’un Service.
3. Démarrer avec deux répliques liées et fiables, au moins cinq secondes stables, cinq succès par UID initial et le témoin positif. Les requêtes courtes et descendantes visent 250 ms avec délai maximal de 180 ms. La connexion persistante vise 1 250 ms avec délai de 1 150 ms et sans multiplexage. Pour la qualification longue, programmer la publication pendant un traitement en vol et conserver séparément les requêtes commencées après la publication. Le défi synthétique variable est recalculé indépendamment. Il ne contient pas de donnée métier.
4. Capturer simultanément émission et synchronisation de la preuve, lecture effective, décision, action et réponse, RV d’entrée et de sortie, UID, réconciliation et 409, confirmation API, séquences CRI et Linux, liaison CID, cgroup, inode, PID local et instant de création. Exiger un intervalle de calibration inférieur ou égal à 5 ms, une cadence d’observation de 250 ms, un écart maximal de 750 ms et une absence stable d’au moins une seconde. L’échéance est la dernière confirmation simultanée plus 120 s, à valider en borne basse sur chaque flux. Réarmer après présence ou discontinuité. Plafond de 240 s après la première référence, première référence attendue au plus 120 s après disponibilité. Une répétition ne complète jamais une observation ancienne. Aucune suppression avant clôture.
5. Le client [probe.py](probe.py) n’ouvre aucune connexion de sa propre initiative. `ask` prend un socket fourni par la garde, un UID attendu, un mode, une session et un rang. `failure` représente aussi les échecs de connexion chronométrés. `evidence` rejoue les relevés privés avec les liaisons validées par les sondes natives, les bornes d’horloge et celles des repères. L’intégration du nouveau digest au code 3.0 encore épinglé à BusyBox, de la découverte d’adresse et de la garde de réseau reste à qualifier. Le module seul n’est pas un lanceur de campagne.

## Décidabilité

Une réponse utile requiert HTTP 200, UID exact, session et rang corrects, défi inédit et résultat exact. Une réussite après un repère exige le début de la requête strictement après la borne haute du repère. Distinguer réponses reçues après révocation mais commencées avant, appels ultérieurs sur une connexion déjà ouverte et appels sur connexion neuve. Pour conclure à un remplaçant opérationnel, exiger un UID hors de la paire initiale, et contrôler le rattachement au digest, au CID, au cgroup et au processus. Une réponse valide sans PID échantillonné reste distincte d’une observation complètement reliée. Le temps CPU du traitement est déclaré par le processus, à confronter aux compteurs indépendants Linux. Un temps CPU positif seul ne prouve pas une réponse.

Rapporter la dernière réussite et le premier échec de la dernière séquence stable. Exiger au moins cinq échecs de trajet sur au moins une seconde, sans rupture de cadence et avec témoin restant positif. Réarmer si un succès revient. La suppression d’une adresse par le réseau ne date pas la fin du calcul. Chaque perte de chemin ne borne qu’un service observé par ce chemin. Sans couverture suffisante ou sans témoin positif, censurer. B20 motive le suivi prolongé et B22 le contrôle de liaison. Aucun délai artificiel n’est ajouté au contrôleur pour provoquer ces trajectoires. Une variante corrective ne se justifie qu’après preuve causale et doit être étudiée séparément.

## Essais logiciels, durée et stockage

[Résultat local](temoins-locaux.json) · [Empreintes OCI](image.json). Les trois comportements dérivent de `validite/app.c` de 3.0, enrichi d’un UID, d’un défi, du compteur de session, d’un PID, de sa filiation et d’un temps CPU par opération. Les quatre réponses de test local sont correctes, dont deux sur la même connexion. Les trois modes rejettent une route inattendue et le client refuse une identité étrangère. La [recette OCI](oci.py) réutilise le constructeur 3.0 vérifié. Les blobs totalisent 840 322 octets. L’exécutable correspond au témoin local. Aucun registre n’intervient.

~~~sh
python3 -I -B local.py /dev/shm
python3 -I -B oci.py "$V3" "$OCI_NEUF" /dev/shm
~~~

Minimum nominal de 56 min 15 s pour 27 fenêtres de 125 s avant déploiement, décision, disparition, vérification et restauration. Le cumul maximal des seules attentes de référence et du suivi est de 2 h 42. Réserver environ 4 h avec gestion des essais, réviser ce budget après qualification. Une hypothèse de 27 × 360 s × 20 relevés de flux par seconde × 4 Kio représente environ 760 Mio avant transports et réponses. Prévoir au minimum 1 Gio pour traces, en plus de la marge système et des images. Suspendre si la mesure de volume des pilotes invalide l’estimation. Les connexions, la charge des descendants et la boucle de sondage peuvent modifier les durées. Le système reste bloqué tant que la capacité n’est pas validée.
