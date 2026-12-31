# Délai avant la commande NeuVector sur HTTP04

Le [bras NeuVector de la qualification 01](../nvhttp/QUALIFICATION_01_FR.md) donne **3,350765 s de la décision TRG à l’intention du PATCH**. Les deux vérifications de la cible et de l’autorisation représentent 2,049978 s, soit 61,18 % de cet intervalle. Le pont n’a encore demandé aucune modification de quarantaine pendant ces vérifications. Cette observation unique ne mesure ni le temps de programmation du noyau ni le délai propre au produit NeuVector.

Le retrait et la réautorisation concernent le même Pod. Les valeurs sont exprimées en millisecondes, chacune depuis sa décision respective. Les lignes intermédiaires donnent des durées de phase. Les totaux en gras sont cumulatifs.

| Phase observée | Retrait | Réautorisation |
|---|---:|---:|
| Décision TRG → fin de l’écriture du journal | 9,400 | 10,812 |
| Fin de cette écriture → entrée dans l’adaptateur | 957,807 | 1 551,952 |
| Première vérification Kubernetes et des signatures | 1 108,047 | 850,124 |
| Deux lectures de workloads et une de configuration NeuVector | 333,579 | 405,122 |
| Deuxième vérification juste avant commande | 941,931 | 829,885 |
| **Décision → intention du PATCH** | **3 350,765** | **3 647,895** |
| Intention du PATCH → réponse HTTP | 132,017 | 99,797 |
| Relecture de l’état demandé et de l’état observé | 257,772 | 282,267 |
| Dernière vérification Kubernetes et des signatures | 804,276 | 871,934 |
| **Décision → fin de confirmation de l’adaptateur** | **4 544,829** | **4 901,893** |

## Ce qui est localisé

Le [pont](../../neuvector/adapter.py) vérifie la génération et le lien entre le journal, son ancre, l’évaluation, le Deployment, le ReplicaSet et le Pod avant la consultation de NeuVector. Il répète cette validation après consultation pour détecter un changement avant le PATCH, puis une dernière fois après relecture. Le délai de commande précède la réponse et la confirmation finale. L’événement d’intention précède même l’ouverture de la connexion HTTPS de commande. Les horodatages ne donnent pas l’instant de départ du paquet.

Le [lecteur](../../neuvector/live/fenced_reads.sh) encadre cinq GET parallèles par deux GET du journal. Un processus `kubectl get --raw` est lancé pour chacun. Les trois intervalles successifs valent 117,608 + 794,510 + 100,438 ms lors du premier passage et 172,232 + 508,395 + 125,261 ms lors du second. Les cinq lectures concurrentes sont comptées du premier début à la dernière fin. Les 14 appels avant commande occupent ainsi 1 818,444 ms de fenêtres sans double comptage. Le reste des deux vérifications inclut les échanges et contrôles du pont. Les mesures ne séparent pas le démarrage des processus, l’authentification, les échanges réseau et le traitement serveur.

Le segment précédant l’entrée dans l’adaptateur inclut des contrôles d’exclusivité, le rapprochement des reçus et la transmission au pont. Les traces ne ventilent pas ces coûts. Les délais de transport HTTP des sondes indépendantes restent ceux de la [qualification](../nvhttp/qualification-01.csv), avec les échecs de santé locale conservés. Une seule paire hors série ne démontre aucun avantage causal.

## Amélioration à éprouver

Une variante pourrait conserver un lecteur authentifié dans le processus déjà autorisé et réutiliser ses connexions pendant le bras. Elle devrait effectuer exactement les mêmes lectures fraîches en ordre 1–5–1, sans cache, avec les mêmes contrôles de signature, d’identité, de génération, de durée et d’exclusivité. Instrumenter séparément les étapes avant l’entrée dans le pont et les appels serveur permettrait de vérifier le gain éventuel. Aucun gain n’est imputé à cette proposition.

## Vérification

[Table en nanosecondes](qualification-01-delay.csv) et [empreinte SHA-256](qualification-01-delay.csv.sha256). Les colonnes `k1`, `k2`, `k3` détaillent les fenêtres des lectures déjà incluses dans les trois passages. Les durées inter-composants utilisent les repères UTC contrôlés de la paire, jamais la différence de temps monotones de nœuds distincts. La résolution des fichiers de temps du client Kubernetes est la microseconde. Le seuil d’horloge de 5 ms ne certifie pas l’exactitude absolue ni l’absence de décalage entre machines.

Le [rejeu](replay.py) exige les deux copies de chaque bras, contrôle les empreintes des archives avec le CSV publié et rejoue la qualification. Il recalcule les étapes depuis les décisions, écritures, horodatages des 21 lectures par opération et traces du relais, revalide les objets et signatures et rapproche les deux totaux de retrait avec le résultat publié.

```bash
sha256sum --quiet -c qualification-01-delay.csv.sha256
python3 -I -B replay.py --aks "$aks31" "$dual_trg" "$dual_nv" --check
```

Le rejeu retourne 0 sur la paire de qualification. L’inversion des deux bras est refusée au code 3. Des tests en mémoire ont également vérifié le refus d’une lecture hors ordre, d’un journal provenant de l’autre opération, d’une borne manquante et d’une intention manquante. Les archives privées n’ont pas été modifiées.
