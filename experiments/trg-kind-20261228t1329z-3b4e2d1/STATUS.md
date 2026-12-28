# État de la reprise kind

**Collecte bloquée avant création.** Au lancement des deux voies à 13 h 55 UTC le 28 décembre 2026, C disposait de 1 367 Mio libres. La commande de collecte de chaque voie a renvoyé 75. Aucun namespace, Pod, cluster, réseau, volume de cluster ou registre n’a été créé. Aucun pilote sur le lab et aucune tentative supplémentaire enregistrée.

| Voie | Départ retenu | Manque lors du lancement | Premier travail après qualification |
|---|---:|---:|---|
| kindnet | 4 096 Mio | 2 729 Mio | p3-05-40-8 puis p3-05-20-8 |
| P2 isolée, après retrait de kindnet | 12 288 Mio | 10 921 Mio | Pilote positif ligne 1 et témoin ligne 4, puis p2-plan-01 |

Le seuil historique de création impose plus de 1 450 Mio. À 1 367 Mio il manquait déjà plus de 83 Mio pour ce seul seuil. Le seuil d’arrêt reste à 1 200 Mio et le minimum de mémoire disponible à 2 000 Mio. Les montants du tableau sont des marges de reprise choisies pour cette campagne. Prévoir **12 Gio libres sur C** avant de lancer les deux voies successives et refaire la vérification avant chaque création.

Les trois VHDX détectés sont sur C. Les 884 381 Mio logiquement libres vus par Ubuntu lors du premier lancement ne garantissent pas la croissance du VHDX. Aucun autre volume de données inscriptible n’a été identifié. Aucun disque déplacé, aucune purge, aucun fichier personnel supprimé. Les conteneurs hors campagne sont restés intacts. [Stockage](inventory/storage.json) · [Lancement kindnet](inventory/launch-kindnet.json) · [Lancement P2](inventory/launch-p2.json) · [Résultat du contrôle final](checks/completeness.json)

## Reste à exécuter

| Série | Résultats / plan | Manque | Contrôles indépendants | Autres conditions |
|---|---:|---:|---:|---|
| P1 longue | 5/10 | 5 | 1 | Vérifier les témoins processus sur les deux nœuds, puis 06 à 10 et contrôle de 04 |
| P2 réseau | 0/40 | 40 | 0 | Cilium et Hubble à installer sur la cible neuve, deux pilotes réels, attribution et restauration à qualifier |
| P3 | 78/160 | 82 | 4 | Montée en charge et clôture par une lecture Pods valide à qualifier |
| P4 et P1 courte | 45/90 | 45 | 30 | Blocs 16 à 30, puis dix triplets complets de sensibilité |
| P5 | 56/120 | 64 | 4 | Deux pilotes, quatre calibrations. 15 paires à 120 et 17 à 180, puis deux paires diagnostiques |
| Ensemble | 184/420 | 236 | 39 | 275 unités hors pilotes et calibrations |

La liste exhaustive se trouve dans [missing.csv](missing.csv) et [supplementary.csv](supplementary.csv). [remaining.json](plans/remaining.json) ordonne les 196 unités kindnet. [p2.json](plans/p2.json) suit les 40 numéros du plan P2. [extras.json](plans/extras.json) lie les 39 contrôles à leurs tentatives d’origine. La position de P2 dans le tableau global ne modifie pas son ordre propre.

## Commandes de reprise depuis Ubuntu 22.04 sous WSL2

Utiliser le dossier privé de la reprise. La copie de consultation ne contient ni les exécutables ni l’archive OCI. La commande `check` doit réussir avant un nouveau départ. Les contrôles d’identité doivent ensuite réussir sur les clusters neufs. La commande `collect` prépare la cible dédiée, exécute les pilotes et les étapes de qualification, puis parcourt le plan par ordre, avec les contrôles séparés pour kindnet. Le chemin de collecte réel reste à éprouver sur les nœuds.

```bash
cd "$HOME/trg-azure/trg-kind-20261228t1329z-3b4e2d1"
sha256sum --quiet -c SHA256SUMS
bash tools/resume.sh kindnet check && bash tools/resume.sh kindnet collect
```

Après une tranche, inspecter le journal et vérifier les résultats. En cas d’interruption avec tentative ouverte, exécuter `bash tools/resume.sh kindnet recover` avant `bash tools/resume.sh kindnet collect`. En présence d’un incident technique, résoudre sa cause avant la reprise. Les résultats scientifiques, censures et échecs compris, restent clos. Le gestionnaire refuse une identité non reconnue. Une création partiellement effectuée sans preuve d’identité exige une revue locale. Aucune commande de suppression générique n’est prévue.

Après obtention et vérification des résultats de la voie kindnet, la commande `close` contrôle les preuves, sauvegarde les observations et vérifie la propriété de la cible avant retrait. Pour la seconde voie, exécuter successivement les commandes suivantes en respectant chaque retour.

```bash
bash tools/resume.sh kindnet review && bash tools/resume.sh kindnet close
bash tools/resume.sh p2 check && bash tools/resume.sh p2 collect
bash tools/resume.sh p2 review && bash tools/resume.sh p2 close
```

Après une interruption de P2, le point de reprise est `bash tools/resume.sh p2 recover` puis `bash tools/resume.sh p2 collect`. Le registre est commun, les cibles et les preuves de qualification sont séparées. La voie P2 peut être préparée indépendamment si aucune cible kindnet n’est active. Les téléchargements futurs concernent le chart et les images publiques épinglées. Aucun accès à l’ancien ACR n’est nécessaire.

Pour contrôler l’effectif après une tranche, exécuter depuis la racine privée avec l’environnement de [validation](VALIDATION.md) la commande `python3 -B tools/complete.py`. Elle rapproche le plan initial et les journaux de la reprise. Le code 2 signale des unités ou des prérequis encore absents. Une divergence de preuve provoque une erreur. Les CSV de cette livraison constituent l’état de départ vérifié, à préserver pour la comparaison suivante.
