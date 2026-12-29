# Diagnostic de l’horloge commune de WSL2

[Mesures et configuration](../../export/diagnostic/) · [Appels et bornes](sauts.csv) · [Modes de réglage](modes.csv) · [Bilan](bilan.csv) · [Événements](alignement.json)

Le pilote initial avait atteint 49,619590 ms avant révocation. La préqualification indépendante de référence avait atteint 105,736007 ms et rendu 75 sans démarrer le collecteur. Les quatre diagnostics suivants ne sont ni des préqualifications ni des observations P2. Ils ne remplissent aucune unité.

## Tests réels du 29 décembre 2026

| Série | Début UTC | Lectures | Amplitude en ms | Sauts système | Changements supérieurs à 1 ms reliés à initd | Appels timesyncd | Appels chronyd |
|---|---|---:|---:|---:|---:|---:|---:|
| d1 | 09:02:52 | 1601 | 132,479285 | 5 | 5/5 | 5 | 80 |
| d2 | 09:06:43 | 1601 | 224,676567 | 6 | 6/6 | 6 | 85 |
| d3 | 09:09:52 | 3601 | 99,233203 | 12 | 10/10 | 0 | 203 |
| d4 | 09:18:04 | 1601 | 10,826176 | 5 | 5/5 | 0 | 80 |

D1 mesure le fonctionnement initial. À 2026-12-29T09:06:07Z, le service Ubuntu a été arrêté sans modifier son activation au démarrage. La requête de statut de synchronisation du diagnostic a été suivie du redémarrage du service via une interface activable par D-Bus. Les appels du service sont visibles dans D2. Ce diagnostic est conservé et ne représente pas un arrêt effectif du service.

D3 suit l’arrêt à 2026-12-29T09:09:31Z, avec lecture de l’état du service sans appel au fournisseur de synchronisation d’Ubuntu. La source PHC0 reste sélectionnée par chronyd. Sur les 160 dernières secondes de D3, la variation est de 10,129544 ms. La totalité de la transition figure dans le tableau. La période finale, de même durée que D1, décrit la stabilisation.

D4 évalue une durée identique à D1 après le renouvellement des échantillons de synchronisation. [Décision préalable](../../export/diagnostic/decision-d4.json). L’amplitude est de 10,826176 ms sur cette dernière fenêtre de 160 s. Les 1 601 lectures entrent dans le calcul. La préqualification indépendante conserve sa durée de 120 s et ses propres observations.

![Traces intégrales](horloge.svg)

## Attribution et limites

Chaque lecture de temps réel u est encadrée par les temps monotones a et b. Les bornes de décalage sont [u − b, u − a]. Le calcul soustrait le minimum des bornes basses au maximum des bornes hautes, en nanosecondes entières. La colonne RAW est un diagnostic de fréquence. La décision expérimentale conserve le couple UTC et monotone du protocole.

Les observations ont été espacées de 100 ms. La trace noyau emploie la base monotone avec affichage à la microseconde. Le rapprochement exige un seul appel réussi de début et fin compatibles avec l’intervalle entre deux observations. Les 26 changements attribués à initd sur 26 de plus de 1 ms sont accompagnés d’un passage dans do_settimeofday64. Le seuil descriptif de 1 ms ne retire aucune lecture ni aucun appel de l’amplitude. Le rapprochement concerne les exécutions actuelles. Les sauts d’archives sans trace système contemporaine restent sans attribution certaine.

Le nom du processus et les appels concordent avec la présence de /initd dans la distribution Docker Desktop. Le nom seul ne certifie pas le chemin de chaque exécutable. Une [observation indépendante signalée à Docker](https://github.com/docker/desktop-feedback/issues/761) décrit le même mécanisme. Les réglages exposés localement et la [documentation des paramètres Docker Desktop](https://docs.docker.com/desktop/settings-and-maintenance/settings/) n’ont fourni aucun réglage vérifié pour transformer ces pas en corrections progressives.

Les modes de clock_adjtime distinguent les corrections de fréquence et de phase des mises à l’heure immédiates. Les modes 0x1c concernent les bornes d’erreur et l’état. Le mode 0x4002 agit sur la fréquence et le tick, 0x203d comporte la correction de phase progressive. Les retours sont conservés. Une lecture de contrôle n’est pas assimilée à un réglage. Le noyau a reçu 168 rappels Hyper-V et exécuté 0 fois hv_set_host_time dans les traces. Voir le [pilote du noyau WSL correspondant](https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.6.87.2/drivers/hv/hv_util.c#L323-L350).

La sélection de PHC0 est attestée aux relevés de contrôle. Les retours de clock_adjtime incluent 4 codes TIME_ERROR pendant D3 et 0 pendant D4. [Le manuel Linux](https://man7.org/linux/man-pages/man2/adjtimex.2.html) décrit cet indicateur d’état de synchronisation du noyau. Il interdit de certifier la synchronisation en continu à partir des seuls instants de consultation de chronyd. Les quatre séries conservent leurs appels, y compris ces retours.

## Périmètre et retour arrière

Windows 11 build 26300.10251, WSL 2.5.9.0, noyau 6.6.87.2-microsoft-standard-WSL2, Docker Desktop 4.82.0.233772, moteur 29.6.1. Ubuntu 22.04 et docker-desktop sont actifs. Les trois nœuds ont le même noyau, la même identité de démarrage et la même source TSC que le lanceur. Leurs espaces de noms temporels sont distincts de celui du lanceur, avec deux décalages nuls. Le contrôle natif de l’identité de démarrage et des sondes reste actif.

W32Time fonctionne sur Windows. Le service invité vmictimesync sur cet hôte est arrêté. Les mécanismes de l’invité WSL incluent le pilote Hyper-V, le périphérique PHC et chronyd. Le service timesyncd est propre à Ubuntu mais agit sur la même horloge. Les journaux retenus contiennent 0 événements Windows de temps ou de veille et 0 changements de service ou événements de temps Linux dans les fenêtres. La synchronisation déclarée au PTP de l’hôte ne garantit pas une précision UTC absolue de 5 ms.

**Décision de reprise.** La réduction observée entre D1 et D4 est de 91,83 % sur 160 s. Le service Ubuntu est arrêté pour la session. Cette mesure améliore la stabilité sans garantir le franchissement du seuil. Le mécanisme de mise à l’heure par pas reste actif. La fréquence ajustée par chronyd s’est stabilisée à environ 83 ppm dans le sens d’une accélération. Le décalage entre le temps monotone et l’horloge brute évolue de 13,22 ms pendant D4. Les ajustements mesurés dans le même intervalle expliquent pourquoi la proximité instantanée avec PHC0 et la stabilité de l’écart UTC moins monotone sont deux questions distinctes.

Un seul appel du lanceur officiel a été effectué après cette intervention et la revalidation de la cible. [Mesures de s01](../prequalification/s01/horloge.svg) · [Reçu](../../export/prequalification/s01/recu.json). Les quatre reculs s’observent aux indices 103, 223, 343 et 463. Le traçage système avait été retiré avant cette préqualification. Une attribution directe à un processus dans s01 n’est donc pas possible.

**Action restante.** Faire corriger ou rendre configurable par Docker Desktop le réglage périodique effectué par initd afin qu’une seule discipline progressive règle l’horloge, en conservant la resynchronisation après suspension. Aucun paramètre supporté permettant ce changement n’a été identifié sur cette version. Il faut une solution validée pour le moteur existant, avec vérification de l’identité de la cible et de la synchronisation effective. Un redémarrage de Docker interromprait les trois nœuds. Aucun redémarrage ni modification de moteur n’a été tenté. Les 40 emplacements et les deux pilotes restent en attente. La reprise sécurisée figure dans [REJEU.md](../../REJEU.md).

Les sondes et points de trace temporaires ont été retirés. Aucun redémarrage global, aucun réglage manuel d’heure, aucune modification persistante de Windows, du noyau ou d’Hyper-V. L’état de démarrage du service Ubuntu reste activé. Pour le retour arrière, exécuter dans Ubuntu en tant que root `systemctl start systemd-timesyncd` puis vérifier `systemctl is-active systemd-timesyncd`. Cela réintroduit un deuxième régulateur pour les distributions partageant la VM.
