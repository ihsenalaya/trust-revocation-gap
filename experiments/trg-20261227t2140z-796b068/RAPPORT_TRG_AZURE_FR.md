# Révocations TRG sur kind avec registre Azure

**Bilan expérimental du 28 décembre 2026 · campagne partielle · 184 unités achevées sur 380 réalisables**

## Synthèse

Le scénario retenu avec le demandeur utilise le véritable contrôleur TRG et sa source signée sur un hôte WSL2. Deux workers conteneurisés partagent le noyau et les ressources de cet hôte. Azure a hébergé les images. Il n’y a eu ni VM démarrée ni mesure de latence sur Azure. Le scénario physique P3 inter-VM reste ouvert. Le cluster historique du manuscrit n’a pas été utilisé.

Sur les 190 tentatives principales, 184 ont produit une mesure. Parmi les 50 essais instrumentés pour P1 et P4, 30 ont connu un remplacement. P3 comptabilise ses propres remplacements. Six incidents de mesure ont été conservés. Le disque C est passé sous le seuil de 1 200 Mio après le dernier nettoyage. Les 196 unités restantes n’ont pas été lancées. La série P2, conditionnée par Cilium, ajoute 40 essais non exécutés en dehors de ce plan local. Les pilotes, les calibrations et les essais synthétiques restent hors des résultats.

**Le signal le plus net concerne la différence entre les vues.** Sous `grace0`, la confirmation API précède la dernière activité Linux dans les 15 essais courts. La médiane des 15 différences appariées donne à `grace0` un avantage de 0,237 à 0,269 s sur `sigterm` selon l’API confirmée, puis un retard de 2,460 à 2,583 s selon le CRI confirmé. L’API favorise `grace0` dans 14 blocs sur 15 et le CRI favorise `sigterm` dans les 15. Le sens médian se maintient sur les 14 paires sans relance expérimentale. Une confirmation d’absence d’une seconde ne garantit pas une absence durable.

| Question | Mesure | Résultat dans ce lab | Preuve principale | Incertitude dominante |
|---|---|---|---|---|
| P1 · Dernier processus | Bornes d’arrêt par cgroup et ordre API/CRI | Présence Linux après confirmation API dans 26/45 essais et après confirmation CRI dans 11/45 | [Présences](derived/p1-presence.csv), [épisodes](derived/p14-episodes.csv) | 10/45 fins globales manquantes, suivi strict de 60 s dans 4/5 essais longs |
| P2 · Blocage ciblé | Cinq échecs et témoins simultanés | Indéterminé, 0/40 | [CNI](inventory/cni.txt), [dispositif](inventory/P2.md) | Cilium absent |
| P3 · Effet de la taille | Convergence de la vague, première tentative | De 4,75 à 25,29 s entre 10 et 80, toutes concurrences confondues | [Cellules](derived/p3-cells.csv), [périodes](derived/p3-strata.csv) | 74/78 premières vagues exploitables, quatre incidents à 80, même hôte |
| P4 · Inversion | Différence appariée `grace0 − sigterm` | Inversion observée dès la première absence et à confirmation symétrique | [Effets](derived/p14-paired.csv), [sensibilité](derived/p4-sign.csv) | 15/30 blocs, permutations encore déséquilibrées |
| P5 · Coût et criticité | Durée moyenne bornée à 30 s, GET et compteur | Tendance plus rapide en High, plus lente en Low. Bénéfice à coût égal non établi | [Paires](derived/p5-pairs.csv), [classes](derived/p5-classes.json) | 28/60 paires, une discordance de compteur, intervalles compatibles avec zéro |

Les intervalles entre crochets encadrent une durée, une médiane ou un effet compte tenu du sondage. Les colonnes IC 95 % ajoutent l’incertitude d’échantillonnage. Les temps sont en secondes. Les résultats portent sur le préfixe du plan avant arrêt pour capacité. Une absence de différence détectée ne prouve aucune équivalence.

---

## Cadre expérimental et chronologie

Le plan figé à 22 h 14 UTC le 27 décembre est archivé dans [la version 1.0](inventory/protocol-v1.0.yaml). La [version 1.1](protocol.yaml) modifie uniquement le délai d’une lecture de charge pour P3 à 80, après cinq tentatives invalides à ce palier. Le générateur utilise la graine 20261227. Les unités ont été exécutées en série et entrelacées par blocs. Les mesures d’une même vague, d’une même trace et des deux répliques d’un essai restent groupées. Voir le [registre](derived/attempts.csv), les [effectifs par cellule](derived/counts.csv) et la [progression](derived/blocks.csv).

Les versions kind 0.31.0, Docker 29.6.1, Kubernetes 1.35.0, kubectl 1.36.1, containerd 2.2.0, Debian 12 et le noyau WSL2 6.6.87.2 correspondent aux références v5 disponibles. Le digest BusyBox historique est conservé. Le code opérateur et celui de la source ne présentent pas de différence dans la comparaison Git ciblée. Le binaire Go 1.27.5 est recompilé avec cache limité au namespace et journalisation des requêtes. Le binaire historique sous forme d’image n’a pas été retrouvé. Le contrôleur unique tourne sur loopback sans élection de leader, avec la source Python 3.12.16 et cryptography 48.0.1. La topologie, l’instrumentation, la mémoire et le mode de déploiement diffèrent de v5. L’identité globale d’environnement n’est donc pas acquise. Les deux correctifs Go concernent le dispositif et un test. Aucun algorithme de décision ou d’action n’a été remplacé.

L’image historique de P1/P4 reste identifiée par index, manifeste amd64 et configuration. P3 et P5 utilisent des manifestes distincts créés à partir de la même couche BusyBox, avec des configurations différenciées par étiquette. Les 80 manifestes ont été stockés et relus chez ACR, puis comparés par digest aux images préchargées localement. Les pulls réseau ne sont pas inclus dans les délais. Des digests différents avec couche commune ne reproduisent pas l’hétérogénéité d’un parc logiciel.

La preuve initiale v1 est signée et acceptée en état TRUSTED avant la publication v2. Le changement est réalisé dans la source. La première lecture de v2, la décision, les requêtes d’action et la persistance du statut sont des étapes différentes. Le contrôleur prend l’horodatage de transition au début de la réconciliation. Pour l’éviction il liste les Pods, demande zéro réplique au Deployment puis émet les requêtes Eviction sans délai de suppression explicite, avant de mettre à jour le statut. Le ReplicaSet peut créer un autre Pod dans cet intervalle. L’ordre précis des actions concurrentes ne se déduit pas de la seule apparition d’un nouvel UID. Voir [code d’action](../../operator/internal/enforcement/actions.go) et [réconciliation](../../operator/internal/controller/artifacttrustassessment_controller.go).

Pour P1/P4, t0 va de l’émission signée à la validation durable de la source. Les requêtes encadrent la disponibilité et la lecture. La décision est bornée, sans instant interne exact. La persistance de REVOKED est bornée par les lectures de statut et les échanges HTTP attribuables. Une durée depuis cet état peut donc recouvrir zéro. Les sondes API, CRI et Linux sont actives avant t0. Le témoin à preuve inchangée dure au moins 5,154 s sur les 50 essais terminés, sans action d’éviction. L’absence API signifie qu’aucun Pod ciblé n’est en phase Running dans le namespace. Un Pod en suppression encore Running compte comme présent. Le CRI requiert qu’aucun conteneur ciblé ne soit Running. La première absence est celle de la première séquence stable. Une seconde au moins doit séparer les observations de confirmation, avec un écart admissible de 750 ms. UNKNOWN rompt la séquence. Les retours restent visibles dans les journaux.

## P1 · Dernière activité Linux

**L’API peut précéder la fin observée. Le CRI le peut aussi en présence d’une reprise.** La sonde locale suit l’UID, le CID, le cgroup v2, le PID, son instant de création et les descendants. Elle sépare le processus initial et les processus de la charge des processus techniques. Le PID est vu dans l’espace du worker kind. Un processus présent peut être endormi. La mesure porte sur sa présence, sans mesure du dernier cycle CPU ni trace exhaustive des sorties noyau.

Sur les 45 essais partagés, la médiane de la fin des deux instances originales est comprise entre 6,043 et 6,302 s après t0, avec p95 fragile entre 34,330 et 34,594 s. En intégrant les remplaçants, 35 essais disposent d’une borne d’arrêt confirmée pour tous les conteneurs. La médiane de ces 35 est [8,526 – 8,792], IC 95 % [7,249 – 8,976]. Les 10 autres sont des `sigterm` sans séquence Linux finale complète pour tout le groupe. Leur absence peut biaiser la médiane conditionnelle. Les essais n’ont pas tous la même durée de suivi.

| Observation moins fin Linux globale | Médiane bornée | Avant | Après | Indécidable | Manquant |
|---|---:|---:|---:|---:|---:|
| Première absence API | [0,214 – 0,475] | 16 | 19 | 0 | 10 |
| Confirmation API | [1,464 – 1,720] | 16 | 19 | 0 | 10 |
| Première absence CRI | [−0,002 – 0,306] | 1 | 9 | 25 | 10 |
| Confirmation CRI | [1,248 – 1,552] | 1 | 34 | 0 | 10 |

Un second contrôle répond à une question moins exigeante. Il suffit que la borne basse d’une présence Linux soit strictement postérieure à la borne haute de la confirmation. Les dix `sigterm` sans arrêt global confirmé satisfont tous ce contrôle pour les deux vues. Neuf montrent une première absence ultérieure insuffisante pour confirmer l’arrêt. L’épisode du bloc 12 est censuré en fin de suivi. Au total, une présence ultérieure est donc certaine dans **26/45 essais pour l’API** (57,8 %, IC descriptif par bloc de 51,1 à 64,4 %) et **11/45 pour le CRI** (24,4 %, IC de 17,8 à 31,1 %). Sur les 44 premières tentatives exploitables, les nombres sont 25 et 10. C’est une borne inférieure sur les épisodes observables, incluant des remplaçants. Une présence ultérieure ne signifie pas que le PID d’origine a survécu sans interruption. [Événements, PID et bornes](derived/p1-presence.csv) · [Calcul par bloc](derived/p1-presence.json)

Les 28 essais courts avec un nouveau CID et un nouvel UID se répartissent en 11 `default`, 6 `grace0` et 11 `sigterm`. Dans 16 essais, une vue au moins est redevenue positive après une absence. Les deux décomptes n’ont pas le même sens. Le cas `main-p4-b09-sigterm-86308b71c2de` est instructif. Le CRI confirme à [5,763 – 5,813]. Il observe ensuite le CID lié à l’UID `f015c18…` à [6,014 – 6,064]. Linux situe la dernière fin à [6,263 – 6,522]. Le CRI a bien observé une fenêtre d’absence, suivie d’une reprise. La confirmation ne permettait pas de prédire cette reprise. Voir [traces du bloc 9](raw/main-p4-b09-sigterm-86308b71c2de/) et [épisodes](derived/p14-episodes.csv).

### Deux chronologies vérifiables

Chaque valeur est relative au t0 propre à l’essai. L’audit indépendant [chronologies.json](derived/chronologies.json) donne les identifiants des événements, les fenêtres et les empreintes des journaux décompressés selon la méthode de `src/p14_audit.py`.

| Étape | [Bloc 1, grace0](raw/main-p4-b01-grace0-da7ba67cbb24/) | [Bloc 1, sigterm](raw/main-p4-b01-sigterm-021ea5192a7a/) |
|---|---:|---:|
| Émission UTC le 27 décembre | 22 h 15 min 39,219007 | 22 h 16 min 13,527571 |
| Validation durable UTC | 22 h 15 min 39,231993 | 22 h 16 min 13,535453 |
| Disponibilité constatée | [0,001 – 0,016] | [0,003 – 0,014] |
| Lecture du contrôleur | [4,061 – 4,074] | [3,897 – 3,906] |
| Décision encadrée | [4,061 – 4,177] | [3,897 – 4,009] |
| Départs des deux requêtes Eviction | [4,179 – 4,242] | [4,020 – 4,058] |
| État REVOKED persisté | [4,305 – 4,614] | [3,931 – 4,202] |
| API, première puis confirmation | [4,530 – 4,551] / [5,780 – 5,798] | [4,695 – 4,709] / [5,945 – 5,959] |
| CRI, première puis confirmation | [8,647 – 8,702] / [9,897 – 9,957] | [4,296 – 4,361] / [5,546 – 5,607] |
| Dernière fin Linux observée | [8,397 – 8,662] | [4,046 – 4,306] |
| Remplacement | Oui | Aucun observé |

[Chronologie grace0](figures/p1-grace0.svg) · [Chronologie sigterm](figures/p1-sigterm.svg) · [Chronologie default](figures/p1-default.svg)

### Série longue distincte

Cinq essais `grace0` sur dix ont été lancés, avec les deux workers surveillés. Les cinq chronomètres du gestionnaire dépassent 60 s après confirmation. Quatre essais satisfont aussi le contrôle strict des cinq flux sur 60 s. Le quatrième atteint seulement [59,923 – 59,976] s sur le flux limitant. Il renseigne la reprise déjà observée, sans démontrer la couverture intégrale. Voir [contrôle de suivi](derived/p14-extra.json).

Deux remplaçants ont été observés sur le second worker, un dans chacun des essais 4 et 5. Le CRI borne leur apparition à [6,212 – 6,519] et [6,213 – 6,520] s après t0 et leur durée à [2,700 – 3,304] et [2,700 – 3,303] s. La présence Linux directement observée dure au moins 2,650 et 2,642 s. Le premier relevé de liaison ne donne pas une borne inférieure d’apparition Linux. Le nombre de reprises est donc de 2/5 sur les suivis disponibles, dont 1/4 sur les suivis stricts. La confirmation API précède la dernière fin dans les cinq essais. L’écart médian est [−0,786 – −0,529] s. Les intervalles entre sondages peuvent masquer un épisode plus bref.

## P2 · Attribution d’un blocage réseau

**Indéterminé.** Le [CNI de la cible](inventory/cni.txt) est kindnet. Aucun dispositif Cilium ou Hubble actif n’a été établi. L’AKS recensé était arrêté et sa configuration ne fournit pas cette cible autorisée. Aucune modification du CNI. Le plan de 30 quarantaines et 10 témoins, répartis à égalité entre placements intra et inter-nœuds, est resté intégralement non exécuté.

La lecture de TRG montre que l’étiquette `trustgap.io/quarantined=true` est sélectionnée dans le namespace, sans UID ni digest dans la règle. Une règle de même nom déjà présente peut être acceptée. Une attribution exigerait de comparer tous les Pods sélectionnés au groupe prévu et de contrôler les autres politiques, l’IP et les changements d’UID. Le [dispositif préparé](inventory/P2.md) exige cinq succès initiaux, des connexions neuves espacées de 250 ms, un délai de 180 ms, un serveur témoin indépendant, une sonde locale et cinq échecs consécutifs. À cadence idéale, cinq départs couvrent déjà une seconde, à laquelle le dernier timeout peut ajouter 180 ms. Ce coût théorique ne mesure aucun délai réel de Cilium. Les essais loopback distinguent les états de sonde. Aucun verdict, premier blocage, maintien du témoin ou retour après retrait de règle ne peut être attribué à TRG sur ce lab.

## P3 · Vagues sur deux workers du même hôte

**La convergence observée ralentit avec la taille. L’essai inter-VM Azure n’a pas eu lieu.** Chaque artefact dispose d’un digest, d’une évaluation, d’un Deployment et d’un Pod initial. Les deux workers se partagent les Pods à égalité. Les valeurs 1, 2, 4 et 8 sont des concurrences de réconciliation. Chaque vague utilise un processus neuf et vérifie TRUSTED, les images exécutées, la disponibilité, les quotas et la distribution avant la barrière. Les appels à la source se chevauchent, mais l’émission effective des v2 s’étale. La médiane de cet étalement atteint 0,083 / 0,168 / 0,327 / 0,855 s dans l’ordre des tailles.

Le critère individuel combine lecture de la révocation, statut observé avec action, Deployment à zéro marqué par TRG et absence API stable jusqu’à la fin du suivi. Le délai part de l’émission signée de chaque artefact. La convergence va du premier t0 de la vague au dernier critère satisfait. Après convergence, la cible de suivi supplémentaire est de 3 s. Une réussite précoce est portée aux horizons ultérieurs sans certifier une surveillance continue pendant 60 s. Une absence API ne démontre ni l’arrêt Linux ni une interdiction de recréation future.

### Première tentative et relances

Sur 160 vagues planifiées, 78 ont été lancées et terminées, pour 83 tentatives. Les 74 premières tentatives exploitables portent sur 2 620 artefacts. Quatre vagues à 80, soit 320 artefacts, restent inconnues dans l’analyse de première intention. Avec les relances, les 78 vagues représentent 2 940 artefacts. Les quatre premiers incidents et un échec de relance totalisent cinq incidents de statistiques kubelet. Les observations API récupérables de trois premières tentatives sont décrites à part dans [le contrôle exploratoire](derived/p3-extra-main.json). Aucune relance n’ajoute de répétition indépendante.

| Taille | Premières exploitables / lancées | À 5 s | À 10 s | À 30 s | À 60 s | Convergence médiane [Q1 – Q3] |
|---|---:|---:|---:|---:|---:|---:|
| 10 | 20/20 | 191/200 | 200/200 | 200/200 | 200/200 | 4,75 [4,68 – 5,02] |
| 20 | 19/19 | 143/380 | 380/380 | 380/380 | 380/380 | 8,00 [7,75 – 8,53] |
| 40 | 19/19 | 147/760 | 432/760 | 760/760 | 760/760 | 13,01 [12,31 – 14,42] |
| 80 | 16/20 | 137/1 600 | 363/1 600 | 1 275/1 600 | 1 280/1 600 | 25,29 [23,48 – 27,92] |

Les fractions donnent les confirmations documentées sur toute la cohorte lancée. À 80, les 320 inconnues rendent le taux à 10 s compatible avec 22,69 à 42,69 %, et celui à 60 s avec 80 à 100 %. Sur les 1 280 observables, 28,36 % satisfont le critère à 10 s. En comptant la première séquence même si elle est interrompue ultérieurement, ce nombre monte de 363 à 941. À 40, il passe de 432 à 686. La définition de la stabilité a donc un effet majeur. Les reprises donnent 1 600/1 600 confirmations documentées à 60 s pour les vagues terminées de taille 80. Cette analyse secondaire ne remplace pas les bornes précédentes.

| Taille | 1 réconciliation | 2 | 4 | 8 |
|---|---:|---:|---:|---:|
| 10 | 5,25 [5,00 – 5,50] | 5,00 [4,75 – 5,25] | 4,75 [4,50 – 4,76] | 4,51 [4,50 – 4,75] |
| 20 | 8,90 [8,50 – 9,06] | 8,25 [7,75 – 8,55] | 7,75 [7,47 – 8,00] | 7,21 (n = 4) |
| 40 | 15,92 [14,40 – 16,68] | 13,29 [13,01 – 14,44] | 12,48 [12,28 – 12,90] | 11,90 (n = 4) |
| 80 | 30,09 (n = 4) | 27,84 (n = 4) | 23,48 (n = 3) | 23,46 [23,38 – 24,63] |

Médianes de convergence avec IC bootstrap à 95 % lorsque cinq vagues sont disponibles. Chaque cellule visait dix vagues. Les contrastes appariés restent descriptifs, le test des signes prévu exige au moins six différences non nulles. Aucun p95 ou p99 par cellule n’est fiable. [Courbes](figures/p3.svg) · [Détails par vague](derived/p3-waves.csv) · [Intervalles, horizons et 72 contrastes](derived/p3.json)

### Charge et mécanismes possibles

Le premier signal visible est la hausse de l’attente dans la file. Entre 10 et 80, la médiane des moyennes de file passe de 0,115 à 2,500 s, celle du travail par élément de 0,057 à 0,173 s. Les médianes de vague de première lecture passent de 1,694 à 5,294 s et celles du statut observé de 2,039 à 5,954 s. Les étapes peuvent se chevaucher et leurs médianes ne sont pas additives. À concurrence 1, la hausse descriptive de file est visible dès 10 → 20. Aucun premier goulot causal n’est formellement identifié.

La consommation médiane du contrôleur par vague passe de 0,385 à 4,515 secondes CPU, son pic résident médian de 38,8 à 44,0 Mio. Le pic médian remonté par les sondes nœud passe de 0,64 à 3,12 cœurs. Les valeurs de nœud sur kind peuvent refléter le même hôte. Aucun HTTP 429 et aucune erreur de transport dans les 74 premières vagues exploitables. Le temps d’attente du limiteur client n’est pas identifié et ne vaut pas nécessairement zéro. Les compteurs de réconciliation indiquent respectivement 3, 9, 11 et 0 erreurs et 1 072, 2 624, 6 196 et 9 183 remises en file. Une remise planifiée n’est pas une preuve d’erreur. Parmi les 80, 272, 642 et 1 180 nouveaux UID par taille, 0, 18, 35 et 20 sont vus Running. Toutes les 74 premières vagues exploitables ont au moins un nouvel UID. Dans 39 d’entre elles, au moins un remplaçant a été vu Running. Un UID observé brièvement ne suffit pas à démontrer une activité Linux.

La sonde de charge à 80 a renvoyé 50 états inconnus sur 265 appels en v1.0, y compris les reprises. Après passage de 8 à 20 s, 0/50 en v1.1, dont 12 appels dépassant 8 s. La médiane de convergence des premières vagues exploitables vaut 26,23 s sur 12 vagues avant et 25,04 s sur 4 après. Ce changement est confondu avec la période et l’ordre des cellules. Aucun gain du contrôleur ne peut en être déduit. Les lectures des Pods et les critères sont restés identiques. [Ventilation par période](derived/p3-strata.csv) · [Changement exact](diff/p3-stats.patch)

## P4 · Classement des profils

**L’inversion persiste avec les mêmes règles et le même t0 dans le sous-ensemble mesuré.** Les trois profils utilisent le même BusyBox. `default` lance `sleep 3600` comme PID 1 avec 30 s de grâce effective. `grace0` conserve ce PID 1 avec une grâce nulle. `sigterm` conserve la grâce de 30 s et lance un shell qui intercepte TERM et attend son enfant. Le contraste entre les deux derniers profils mêle grâce et comportement de PID 1. Les signaux du noyau ne sont pas tracés.

Chaque essai commence avec deux Pods prêts d’un même ReplicaSet, sans suppression en cours. Les blocs alternent les workers. Sur les 30 triplets planifiés, 15 sont complets et les six permutations apparaissent 1 à 4 fois chacune. Un incident de liaison sur `sigterm` au bloc 3 laisse 14 triplets complets de première intention. Une relance documentée porte l’analyse des essais terminés à 15 triplets. Les 28 essais avec remplacement restent inclus.

| Profil, n = 15 | API première depuis t0 | API confirmée | CRI première depuis t0 | CRI confirmée | Fin Linux initiale |
|---|---:|---:|---:|---:|---:|
| default | [36,994 – 37,006] | [38,244 – 38,259] | [36,737 – 36,795] | [37,988 – 38,037] | [34,127 – 34,385] |
| grace0 | [4,189 – 4,209] | [5,439 – 5,452] | [6,522 – 6,585] | [7,773 – 7,830] | [6,043 – 6,302] |
| sigterm | [4,683 – 4,703] | [5,933 – 5,953] | [4,289 – 4,345] | [5,539 – 5,598] | [4,014 – 4,272] |

L’IQR de l’API confirmée vaut [1,456 – 1,491], [0,240 – 0,270] et [0,352 – 0,382] s. Pour le CRI confirmé les IQR sont [1,296 – 1,415], [2,371 – 2,506] et [0,223 – 0,341] s dans le même ordre. À 10 s l’API est confirmée dans 0, 15 et 15 essais sur 15. Le CRI l’est dans 0, 10 et 15, avec un cas `grace0` indécidable. À 45 s les deux vues ont confirmé pour les 45 essais, sans garantie contre une reprise. La [table complète](derived/p14.json) fournit également les taux et IC par horizon.

| Origine | Vue | Médiane des différences appariées grace0 − sigterm | IC 95 % |
|---|---|---:|---:|
| t0 | API première | [−0,271 – −0,235] | [−0,742 – −0,207] |
| t0 | API confirmée | [−0,269 – −0,237] | [−0,742 – −0,217] |
| t0 | CRI première | [2,378 – 2,586] | [2,006 – 4,569] |
| t0 | CRI confirmée | [2,460 – 2,583] | [2,005 – 4,575] |
| État | API première | [−0,754 – −0,155] | [−0,802 – −0,128] |
| État | API confirmée | [−0,752 – −0,163] | [−0,796 – −0,130] |
| État | CRI première | [1,833 – 2,556] | [1,682 – 4,585] |
| État | CRI confirmée | [1,915 – 2,552] | [1,698 – 4,593] |

Une différence négative favorise `grace0`. Sur les 14 paires sans relance expérimentale, l’API confirmée depuis t0 est plus précoce pour `grace0` dans 13 cas et le CRI confirmé est plus tardif dans 14. Les médianes appariées valent [−0,270 – −0,240] et [2,348 – 2,474] s. Le test exploratoire des signes avec Holm sur huit contrastes donne respectivement 0,0073 et 0,0010. Pour l’API depuis l’état, trois signes sont indécidables et la borne conservatrice du p ajusté atteint 0,115. Les IC bootstrap sont ponctuels. Pour la fin Linux globale seulement cinq paires sont complètes. L’effet depuis t0 est [4,010 – 4,544] s, IC [−0,455 – 4,781], insuffisant pour un classement robuste. [Vue appariée](figures/p4.svg) · [Calcul des signes](derived/p4-sign.csv)

### Ancienne comparaison asymétrique et repères séparés

| Profil | Nouveau kind, état → API confirmée | Nouveau kind, état → CRI première | Historique S1 v5 uniquement, t0 → API confirmée / état → API confirmée / état → CRI première |
|---|---:|---:|---:|
| default | [33,786 – 34,069] | [32,260 – 32,605] | 36,986 / 33,119 / 30,512 |
| grace0 | [1,215 – 1,500] | [2,223 – 2,534] | 6,529 / 2,750 / 3,005 |
| sigterm | [1,639 – 1,968] | [0,028 – 0,352] | 7,172 / 3,439 / 0,989 |

L’ancienne comparaison donne le même sens. L’asymétrie seule ne suffit donc pas à expliquer le classement observé ici. Les définitions temporelles historiques, l’échantillon et la topologie empêchent une comparaison numérique à environnement identique. Les repères historiques sont exclus de toutes les agrégations.

## P5 · Détection et coût par criticité

**Une tendance favorable à High et défavorable à Low apparaît dans les deux budgets. Un bénéfice à coût égal reste indéterminé.** Les durées portent sur la détection persistée, avec politique d’audit. Aucune fin de processus n’est attendue dans cette expérience.

### Comment les budgets ont été construits

Le [planificateur TRG](../../operator/internal/scheduling/scheduling.go) fonctionne par artefact, sans limiteur global partagé. PeriodicUniform demande un contrôle toutes les τ secondes. Pour High, Medium et Low, Adaptive prend le minimum de τ et du plafond de dégradation divisé respectivement par 2, 1,5 et 1. La classe Critical n’entre pas dans ce plan. Avec quatre digests distincts par classe, le nominal global additionne quatre fois 60 divisé par l’intervalle de chaque classe.

| Budget nominal par minute | Uniform, τ et intervalle | Adaptive, τ | Plafond de dégradation commun | Intervalles Adaptive High / Medium / Low |
|---|---:|---:|---:|---:|
| 120 | 6 | 9 | 9 | 4,5 / 6 / 9 |
| 180 | 4 | 6 | 6 | 3 / 4 / 6 |

Les stratégies ont des τ différents pour égaliser le coût nominal. Le résultat décrit le couple stratégie et configuration. Le pilote de 30 s à 120 a mesuré 120 et 112 appels/min, soit 6,90 % d’écart relatif. Les quatre calibrations exploitables sur cinq tentatives hors campagne sur 72 s, durée divisible par tous les intervalles, retrouvent les deux nominaux. Chaque bras repart d’un nouvel espace, d’une nouvelle clé et d’un nouveau processus. Les deux bras d’une paire reçoivent les douze mêmes changements, planifiés indépendamment du sondage. L’ordre réalisé a commencé par Adaptive dans 9/15 et 5/13 paires. Les anciens taux par artefact ne sont pas utilisés.

### Débit mesuré et concordance

| Nominal | Stratégie | Bras | GET sur la fenêtre | Appels du compteur | GET/min | Part High / Medium / Low |
|---|---|---:|---:|---:|---:|---:|
| 120 | Uniform | 15 | 2 158 | 2 159 | 119,889 | 33,36 / 33,36 / 33,27 % |
| 120 | Adaptive | 15 | 2 160 | 2 160 | 120,000 | 44,44 / 33,33 / 22,22 % |
| 180 | Uniform | 13 | 2 801 | 2 801 | 179,551 | 33,42 / 33,31 / 33,27 % |
| 180 | Adaptive | 13 | 2 790 | 2 790 | 178,846 | 44,44 / 33,33 / 22,22 % |

Les écarts relatifs à la moyenne des débits source sont de 0,093 % et 0,393 %. Par paire, la médiane vaut zéro aux deux budgets. Les maxima atteignent 1,399 % et 2,421 %, avec respectivement 0/15 et 1/13 paire au-delà de 2 %. Le seuil global de 2 % est respecté aux deux budgets. Dans le [bras Uniform de la paire 120-24](raw/main-p5v3-120-24-periodicuniform-0fe79227aa25/), `trustgap_collector_calls_total` augmente de 143 pour 142 lectures source. Une opération à la frontière temporelle est une explication possible. Les journaux n’établissent pas sa cause. Les deux budgets ont moins de 30 paires, et le rapprochement du compteur échoue pour un bras. Le critère complet d’égalité des taux du protocole est donc faux pour chacun.

La source ne montre aucune erreur et aucune lecture en lot dans les fenêtres. Les compteurs de reprises et de lectures évitées ne permettent pas une attribution exhaustive. Une valeur indisponible ne signifie pas zéro. [Rapprochement par bras](derived/p5-audit.csv) · [Dénominateurs et diagnostics](derived/p5-extra.json)

### Effets appariés par classe

Les médianes de `t_state − t0` portent sur 60 événements par classe et par stratégie à 120, et 52 à 180. Les effets sont les moyennes des différences de moyennes par trace, plafonnées à 30 s, Adaptive moins Uniform. Les IC descriptifs utilisent les paires entières. Les 60 ou 52 événements ne constituent pas autant de répétitions indépendantes.

| Nominal | Classe | Médiane Uniform | Médiane Adaptive | Effet moyen borné | IC 95 % | Détections certaines à 5 s, Uniform / Adaptive |
|---|---|---:|---:|---:|---:|---:|
| 120 | High | [2,648 – 2,913] | [2,186 – 2,467] | [−0,905 – −0,376] | [−1,426 – 0,078] | 49 / 60 |
| 120 | Medium | [2,914 – 3,180] | [2,783 – 3,052] | [−0,274 – 0,257] | [−0,361 – 0,342] | 52 / 55 |
| 120 | Low | [3,508 – 3,774] | [3,764 – 4,029] | [0,490 – 1,022] | [−0,281 – 1,838] | 41 / 35 |
| 180 | High | [1,562 – 1,829] | [1,233 – 1,500] | [−0,748 – −0,214] | [−1,056 – 0,099] | 52 / 52 |
| 180 | Medium | [1,991 – 2,254] | [1,897 – 2,167] | [−0,389 – 0,143] | [−0,556 – 0,270] | 52 / 52 |
| 180 | Low | [2,085 – 2,347] | [2,894 – 3,164] | [0,472 – 0,996] | [−0,182 – 1,558] | 52 / 43 |

À 5 s les cas à cheval sur l’échéance sont, par classe High / Medium / Low, 2 / 3 / 6 pour Uniform et 0 / 0 / 1 pour Adaptive à 120. À 180 seuls deux cas Adaptive Low sont indécidables. À 10 s les 672 événements ont été détectés. Les IQR de latence Low passent de [2,518 – 3,054] à [5,050 – 5,582] s à 120, et de [1,704 – 2,240] à [2,707 – 3,237] s à 180. Les autres IQR, les IC et les échéances 10, 20 et 30 s figurent dans [les résultats par classe](derived/p5-classes.json). [Figure coût et latence](figures/p5.svg)

### Fraîcheur et risque de famine

Un dépassement strict de τ concerne un intervalle entre contrôles. Il ne faut pas le confondre avec un changement manqué. Pour Uniform, les 2 338 intervalles observés à 120 et les 2 957 à 180 dépassent tous légèrement τ. Pour Adaptive, aucun dépassement en High ou Medium sur 1 800 et 2 274 intervalles respectivement par budget. En Low, 540/540 puis 672/672 dépassent τ, avec des maxima de 9,186 et 6,292 s. La cadence nominale sans marge ne constitue pas une garantie de fraîcheur stricte. Les durées incluent le coût de collecte et de remise en file.

Aucun écart supérieur à 20 s n’apparaît. Pour une trace Low comportant au moins un tel événement, les bornes supérieures de Wilson à 95 % sont encore de 20,4 % pour 0/15 et de 22,8 % pour 0/13. La durée limitée et les intervalles d’effet compatibles avec zéro excluent de conclure à l’absence de famine future ou à l’équivalence des stratégies.

## Portée et points restant à établir

- L’ordre des vues API et CRI est reproductible sur les blocs observés. La série complète, les dix fins Linux indisponibles et les épisodes entre sondes limitent l’interprétation du dernier processus.
- La charge augmente les délais et l’attente dans la file. L’effet causal d’une architecture multi-VM, la capacité limite et la généralisation à d’autres images restent inconnus.
- L’attribution d’une quarantaine à Cilium et un gain Adaptive démontré à coût égal restent ouverts.
- Les effectifs manquants demeurent visibles. Le [journal de validation](VALIDATION.md) décrit les contrôles d’identité, d’horloge, de couverture, les incidents instrumentaux et les vérifications indépendantes. Le [suivi des ressources](STATUS.md) documente la décision d’arrêt, les coûts et le nettoyage.
